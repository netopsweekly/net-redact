import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  MappingError,
  SCHEMA_VERSION,
  classifyIp,
  exportMapping,
  findIpv4,
  importMapping,
  restore,
  sanitize,
  scanLeaks,
} from '../src/engine';
import en from '../src/i18n/en.json';
import zhTW from '../src/i18n/zh-TW.json';
import ciscoSample from '../src/samples/cisco.txt?raw';
import fortigateSample from '../src/samples/fortigate.txt?raw';
import paloaltoSample from '../src/samples/paloalto.txt?raw';
import syslogSample from '../src/samples/syslog.txt?raw';
import { expectRoundTrip } from './helpers';

const root = resolve(__dirname, '..');

describe('對照表 JSON 匯出入', () => {
  const input = 'ip a 10.1.1.1\nhostname core-1\nenable secret 9 abcDEF123\nip b 198.18.5.5\n';

  it('匯出含 schemaVersion 與 ipMode；匯入後 round-trip 還原', () => {
    for (const ipMode of ['readable', 'fake'] as const) {
      const res = sanitize(input, { ipMode });
      const json = exportMapping(res.entries, res.ipMode);
      const parsed = JSON.parse(json);
      expect(parsed.schemaVersion).toBe(SCHEMA_VERSION);
      expect(parsed.ipMode).toBe(ipMode);
      expect(Array.isArray(parsed.entries)).toBe(true);
      const back = importMapping(json);
      expect(back.ipMode).toBe(ipMode);
      expect(restore(res.output, back.entries).output).toBe(input);
    }
  });

  it('schemaVersion 不符、ipMode 無效、entries 錯誤、非 JSON 皆明確拒絕', () => {
    const codeOf = (s: string) => {
      try {
        importMapping(s);
      } catch (e) {
        return e instanceof MappingError ? e.code : 'other';
      }
      return 'none';
    };
    expect(codeOf('not json')).toBe('invalid-json');
    expect(codeOf('null')).toBe('invalid-json');
    expect(codeOf(JSON.stringify({ schemaVersion: 2, ipMode: 'readable', entries: [] }))).toBe('schema-version');
    expect(codeOf(JSON.stringify({ ipMode: 'readable', entries: [] }))).toBe('schema-version');
    expect(codeOf(JSON.stringify({ schemaVersion: 1, ipMode: 'x', entries: [] }))).toBe('ip-mode');
    expect(codeOf(JSON.stringify({ schemaVersion: 1, ipMode: 'fake', entries: 'no' }))).toBe('entries');
    expect(codeOf(JSON.stringify({ schemaVersion: 1, ipMode: 'fake', entries: [{ token: 'A' }] }))).toBe('entries');
    expect(
      codeOf(JSON.stringify({ schemaVersion: 1, ipMode: 'fake', entries: [{ token: 'A', original: 'b', category: 'NOPE' }] })),
    ).toBe('entries');
    expect(codeOf(JSON.stringify({ schemaVersion: 1, ipMode: 'fake', entries: [] }))).toBe('none');
  });

  it('匯入還原只認對照表內映射：fake 對照表搭配任何當前選項都能還原', () => {
    const res = sanitize(input, { ipMode: 'fake', macKeepOui: true, keepPublicDns: true });
    const imported = importMapping(exportMapping(res.entries, res.ipMode));
    expect(restore(res.output, imported.entries).output).toBe(input);
  });
});

describe('i18n', () => {
  const enKeys = Object.keys(en).sort();
  const zhKeys = Object.keys(zhTW).sort();

  it('en.json 與 zh-TW.json key 完全一致', () => {
    expect(zhKeys).toEqual(enKeys);
  });

  it('沒有空字串，且兩種語言的 {佔位符} 一致', () => {
    const ph = (s: string) => (s.match(/\{\w+\}/g) ?? []).sort();
    for (const k of enKeys) {
      const a = (en as Record<string, string>)[k];
      const b = (zhTW as Record<string, string>)[k];
      expect(a.trim().length, k).toBeGreaterThan(0);
      expect(b.trim().length, k).toBeGreaterThan(0);
      expect(ph(b), k).toEqual(ph(a));
    }
  });

  it('index.html 與 UI 程式碼用到的每個 i18n key 都存在', () => {
    const html = readFileSync(resolve(root, 'index.html'), 'utf8');
    const keys = new Set<string>();
    for (const m of html.matchAll(/data-i18n(?:-ph)?="([^"]+)"/g)) keys.add(m[1]);
    const main = readFileSync(resolve(root, 'src/ui/main.ts'), 'utf8');
    for (const m of main.matchAll(/\b(?:t|setStatus)\((?:statusSan, |statusRes, )?'((?:status|export|restore|stats|leaks?|map|btn|opt)\.[\w-]+)'/g)) {
      keys.add(m[1]);
    }
    for (const m of main.matchAll(/'((?:status|export)\.[\w-]+)'/g)) keys.add(m[1]);
    expect(keys.size).toBeGreaterThan(40);
    for (const k of keys) expect(enKeys, k).toContain(k);
    // 動態 key：cat.* 與 leak.* 與 vendor.*
    for (const c of ['IP', 'IPV6', 'MAC', 'HOST', 'DOMAIN', 'FQDN', 'EMAIL', 'SECRET', 'PEM', 'KEY', 'DICT', 'DESC']) {
      expect(enKeys).toContain(`cat.${c}`);
    }
    for (const k of ['leak.public-ip', 'leak.plaintext-secret', 'leak.high-entropy', 'vendor.unknown']) expect(enKeys).toContain(k);
  });

  it('介面以英文為主，右上角有 English / 繁體中文 切換', () => {
    const html = readFileSync(resolve(root, 'index.html'), 'utf8');
    expect(html).toContain('<html lang="en">');
    expect(html).toContain('>English<');
    expect(html).toContain('>繁體中文<');
    expect(en['vendor.auto']).toBe('Auto');
    expect(en['vendor.cisco']).toBe('Cisco IOS & ASA');
    expect(en['vendor.paloalto']).toBe('Palo Alto (set / XML)');
    expect(en['vendor.syslog']).toBe('Generic Syslog');
    expect(html).toContain('id="opt-vendor"');
  });
});

describe('4 份內建範例：純合成、通過漏遮掃描、可還原', () => {
  const samples = { cisco: ciscoSample, fortigate: fortigateSample, paloalto: paloaltoSample, syslog: syslogSample };

  const allowedPublic = (ip: string) =>
    /^192\.0\.2\./.test(ip) ||
    /^198\.51\.100\./.test(ip) ||
    /^203\.0\.113\./.test(ip) ||
    /^198\.1[89]\./.test(ip) ||
    /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip);

  it.each(Object.entries(samples))('%s：明確標註純合成、無外部 URL', (_name, text) => {
    expect(text.split('\n').slice(0, 2).join('\n')).toMatch(/SYNTHETIC SAMPLE - 100% fictional/);
    expect(text).not.toMatch(/https?:\/\//i);
  });

  it.each(Object.entries(samples))('%s：只含 RFC1918 / RFC 5737 / RFC 2544 / CGNAT 位址與 example.* 網域', (_name, text) => {
    for (const h of findIpv4(text)) {
      if (h.versionContext) continue;
      const c = classifyIp(h.ip);
      if (c === 'pub') expect(allowedPublic(h.ip), h.ip).toBe(true);
    }
    for (const m of text.matchAll(/[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.(?:com|net|org|io|tw|local|lan|corp|internal)\b/gi)) {
      expect(m[0], m[0]).toMatch(/(^|\.)example\.(com|net|org)$|^dc=|^ntp\.org$/i);
    }
    for (const m of text.matchAll(/[\w.+-]+@[\w.-]+/g)) expect(m[0]).toMatch(/@example\.(com|net|org)$/);
  });

  it.each(Object.entries(samples))('%s：兩種 IP 模式皆 round-trip、0 漏遮警告、含分類計數', (_name, text) => {
    for (const ipMode of ['readable', 'fake'] as const) {
      const res = expectRoundTrip(text, { ipMode });
      expect(res.stats.length).toBeGreaterThan(0);
      const leaks = scanLeaks(res.output, res.outSpans, { keepPublicDns: false });
      expect(leaks, JSON.stringify(leaks)).toEqual([]);
      expect(res.output).not.toMatch(/Demo(Synthetic|Auth|Priv|Community|Trap|Psk)/);
      expect(res.output).not.toMatch(/\$9\$|-AQ==/);
    }
  });

  it('偵測廠牌（Auto 模式僅供 UI 顯示）', () => {
    expect(sanitize(ciscoSample).detectedVendor).toBe('cisco');
    expect(sanitize(fortigateSample).detectedVendor).toBe('fortigate');
    expect(sanitize(paloaltoSample).detectedVendor).toBe('paloalto');
    expect(sanitize(syslogSample).detectedVendor).toBe('syslog');
    expect(sanitize('hello').detectedVendor).toBe('unknown');
  });

  it('Cisco 範例：防誤遮項目保留（.bin、config.xml、OID、版本號、mask）', () => {
    const out = sanitize(ciscoSample).output;
    expect(out).toContain('isr4300-universalk9.17.09.01.SPA.bin');
    expect(out).toContain('flash:config.xml');
    expect(out).toContain('1.3.6.1.4.1.9.9.13.1.3.1.3');
    expect(out).toContain('255.255.255.0');
    expect(out).toContain('0.0.0.255');
  });

  it('Syslog 範例：版本號與檔名保留，MAC／IPv6／Email／FQDN／Bearer 被遮', () => {
    const out = sanitize(syslogSample).output;
    expect(out).toContain('firmware 7.4.3.1');
    expect(out).toContain('flash:isr4300.bin');
    expect(out).not.toMatch(/aa:bb:cc:11:22:33|0050\.7966\.6801|2001:db8|ops@example|lab-gw\.example|DemoSyntheticBearer/);
  });

  it('各廠牌手動模式也能處理對應範例', () => {
    const pairs = [
      ['cisco', ciscoSample],
      ['fortigate', fortigateSample],
      ['paloalto', paloaltoSample],
      ['syslog', syslogSample],
    ] as const;
    for (const [vendor, text] of pairs) {
      const res = expectRoundTrip(text, { vendor });
      expect(res.entries.length).toBeGreaterThan(5);
    }
  });
});
