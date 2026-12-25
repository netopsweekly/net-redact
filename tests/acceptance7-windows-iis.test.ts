import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
// @ts-expect-error 純 JS 腳本，無型別宣告
import { scanDir } from '../scripts/check-no-external.mjs';
import { restore, sanitize, scanLeaks } from '../src/engine';
import { expectRoundTrip } from './helpers';

const root = resolve(__dirname, '..');
const iisSample = readFileSync(join(root, 'src/samples/iis.txt'), 'utf8');

describe('驗收 7：Windows & IIS 去敏規則（machineKey、連線字串密碼、IIS W3C Log）', () => {
  describe('ASP.NET <machineKey>', () => {
    it('遮蔽單行與多行 validationKey / decryptionKey（雙引號與單引號）並可完整還原', () => {
      const cfg = [
        '<system.web>',
        '  <machineKey validationKey="ABCDEF0123456789ABCDEF0123456789" decryptionKey="11223344556677889900AABBCCDDEEFF" validation="SHA1" decryption="AES" />',
        '  <machineKey',
        "    validationKey='99887766554433221100AABBCCDDEEFF'",
        "    decryptionKey='FFEEDDCCBBAA00112233445566778899'",
        '    validation="HMACSHA256" />',
        '</system.web>',
      ].join('\n');
      for (const vendor of ['auto', 'iis'] as const) {
        const res = expectRoundTrip(cfg, { vendor });
        expect(res.output).not.toContain('ABCDEF0123456789ABCDEF0123456789');
        expect(res.output).not.toContain('11223344556677889900AABBCCDDEEFF');
        expect(res.output).not.toContain('99887766554433221100AABBCCDDEEFF');
        expect(res.output).not.toContain('FFEEDDCCBBAA00112233445566778899');
        expect(res.output).toContain('validation="SHA1"');
        expect(res.output).toContain('decryption="AES"');
        expect(res.output).toContain('validation="HMACSHA256"');
        expect(res.entries.filter((e) => e.category === 'KEY').length).toBe(4);
      }
    });

    it('保留 AutoGenerate / AutoGenerate,IsolateApps 不誤遮', () => {
      const cfg = '<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate" />';
      const res = sanitize(cfg, { vendor: 'iis' });
      expect(res.output).toBe(cfg);
      expect(res.entries).toEqual([]);
    });
  });

  describe('web.config 連線字串密碼（Password=、pwd=）', () => {
    it('遮蔽 Password= 與 pwd=（含逗號與 XML 實體），不破壞非敏感欄位與 XML 結構', () => {
      const cfg = [
        '<connectionStrings>',
        '  <add name="MainDb" connectionString="Server=db01.corp.example;Database=SalesDb;User Id=app_user;Password=Sup3r!Pass,2026&amp;ok;Encrypt=True;TrustServerCertificate=False;" providerName="System.Data.SqlClient" />',
        '  <add name="LogDb" connectionString="Data Source=10.20.30.40,1433;Initial Catalog=Logs;uid=log_w;pwd=LogPwd#9988;MultipleActiveResultSets=True;" />',
        '</connectionStrings>',
      ].join('\n');
      for (const vendor of ['auto', 'iis'] as const) {
        const res = expectRoundTrip(cfg, { vendor });
        expect(res.output).not.toContain('Sup3r!Pass,2026&amp;ok');
        expect(res.entries.some((e) => e.category === 'SECRET' && e.original === 'Sup3r!Pass,2026&amp;ok')).toBe(true);
        expect(res.output).not.toContain('LogPwd#9988');
        expect(res.output).toContain('Database=SalesDb;');
        expect(res.output).toContain('Encrypt=True;TrustServerCertificate=False;');
        expect(res.output).toContain('Initial Catalog=Logs;');
        expect(res.output).toContain('MultipleActiveResultSets=True;');
        expect(res.output).toContain('providerName="System.Data.SqlClient"');
        expect(res.output).toContain('<connectionStrings>');
        expect(res.output).toContain('</connectionStrings>');
      }
    });

    it('支援單引號包裹與獨立非 XML 連線字串行', () => {
      const cfg = [
        '<add name="Q" connectionString="Server=10.1.2.3;Database=App;Password=\'P@ss;word!1\';Encrypt=True;" />',
        'Server=10.1.2.4;Database=App2;pwd=StandaloneSecret!42;Encrypt=True;',
      ].join('\n');
      const res = expectRoundTrip(cfg, { vendor: 'iis' });
      expect(res.output).not.toContain('P@ss;word!1');
      expect(res.output).not.toContain('StandaloneSecret!42');
      expect(res.output).toContain('Database=App;');
      expect(res.output).toContain('Database=App2;');
    });
  });

  describe('IIS W3C Extended Log（#Fields: 辨識 c-ip、s-ip、cs-username）', () => {
    it('正確去敏並還原 c-ip、s-ip、cs-username，且不破壞 0.0.0.0、127.0.0.1、子網路遮罩、版本號、檔名與匿名 -', () => {
      const log = [
        '#Software: Microsoft Internet Information Services 10.0',
        '#Version: 1.0',
        '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip sc-status',
        '2026-12-20 09:00:01 10.40.50.10 GET /app/report.xml version=10.0.19041.1 443 CORP\\alice.ops 198.51.100.77 200',
        '2026-12-20 09:00:02 10.40.50.10 POST /api/sync mask=255.255.255.0 443 - 203.0.113.45 200',
        '2026-12-20 09:00:03 127.0.0.1 GET /health - 80 svc_probe 0.0.0.0 200',
        '2026-12-20 09:00:04 2001:db8:10::5 GET /v6 - 443 bob_admin 2001:db8:20::9 200',
      ].join('\n');
      for (const ipMode of ['readable', 'fake'] as const) {
        const res = expectRoundTrip(log, { vendor: 'iis', ipMode });
        expect(res.output).not.toContain('10.40.50.10');
        expect(res.output).not.toContain('198.51.100.77');
        expect(res.output).not.toContain('203.0.113.45');
        expect(res.output).not.toContain('CORP\\alice.ops');
        expect(res.output).not.toContain('svc_probe');
        expect(res.output).not.toContain('bob_admin');
        expect(res.output).not.toContain('2001:db8:10::5');
        expect(res.output).not.toContain('2001:db8:20::9');
        // 不誤殺項目
        expect(res.output).toContain('127.0.0.1');
        expect(res.output).toContain('0.0.0.0');
        expect(res.output).toContain('255.255.255.0');
        expect(res.output).toContain('version=10.0.19041.1');
        expect(res.output).toContain('/app/report.xml');
        expect(res.output).toContain(' 443 - ');
        expect(res.entries.some((e) => e.category === 'USER')).toBe(true);
      }
    });

    it('支援同檔多段不同 #Fields: 欄位順序', () => {
      const log = [
        '#Fields: date time c-ip cs-username',
        '2026-12-20 10:00:00 198.51.100.11 DOMAIN\\userA',
        '#Fields: date time cs-username s-ip c-ip',
        '2026-12-20 10:05:00 DOMAIN\\userB 10.50.60.70 203.0.113.22',
      ].join('\n');
      const res = expectRoundTrip(log, { vendor: 'auto' });
      expect(res.detectedVendor).toBe('iis');
      expect(res.output).not.toContain('DOMAIN\\userA');
      expect(res.output).not.toContain('DOMAIN\\userB');
      expect(res.output).not.toContain('198.51.100.11');
      expect(res.output).not.toContain('10.50.60.70');
      expect(res.output).not.toContain('203.0.113.22');
    });
  });

  describe('合成 Windows / IIS 範例完整驗證', () => {
    it('Auto 與手動 iis 模式皆 100% 往返還原且 0 外洩警告', () => {
      for (const ipMode of ['readable', 'fake'] as const) {
        for (const vendor of ['auto', 'iis'] as const) {
          const res = expectRoundTrip(iisSample, { vendor, ipMode });
          expect(res.detectedVendor).toBe('iis');
          const leaks = scanLeaks(res.output, res.outSpans, { keepPublicDns: false });
          expect(leaks, JSON.stringify(leaks)).toEqual([]);
          expect(res.output).not.toContain('A1B2C3D4E5F60718293A4B5C6D7E8F90112233445566778899AABBCCDDEEFF00');
          expect(res.output).not.toContain('99887766554433221100FFEEDDCCBBAA0011223344556677');
          expect(res.output).not.toContain('DemoSqlPass!2026');
          expect(res.output).not.toContain('DemoAudit,Pass&amp;99');
          expect(res.output).not.toContain('CORP\\demo.admin');
          expect(res.output).not.toContain('svc_reporter');
          expect(res.output).toContain('255.255.255.0');
          expect(res.output).toContain('127.0.0.1');
          expect(res.output).toContain('0.0.0.0');
          expect(res.output).toContain('version=10.0.19041.1');
          expect(res.output).toContain('/reports/export.xml');
        }
      }
    });

    it('模擬 AI 回覆僅含部分代號時也能正確還原', () => {
      const res = sanitize(iisSample, { vendor: 'iis' });
      const keyTok = res.entries.find((e) => e.category === 'KEY')!.token;
      const secTok = res.entries.find((e) => e.category === 'SECRET')!.token;
      const usrTok = res.entries.find((e) => e.category === 'USER')!.token;
      const aiReply = `Rotate ${keyTok}, update ${secTok}, and audit ${usrTok}.`;
      const restored = restore(aiReply, res.entries);
      expect(restored.count).toBe(3);
      expect(restored.output).toContain('A1B2C3D4E5F60718293A4B5C6D7E8F90112233445566778899AABBCCDDEEFF00');
      expect(restored.output).toContain('DemoSqlPass!2026');
      expect(restored.output).toContain('CORP\\demo.admin');
    });
  });

  describe('導流 CTA、免責聲明、品牌紅線與外連防護', () => {
    const tmp = mkdtempSync(join(tmpdir(), 'net-redact-cta-'));
    afterAll(() => rmSync(tmp, { recursive: true, force: true }));

    it('check-no-external 允許白名單 <a href> 導流連結，但仍封鎖同網址用於 <script> 或 fetch', () => {
      const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'">`;
      const ctaUrl = 'https://netopsweekly.substack.com/subscribe?utm_source=net-redact&utm_medium=tool';
      const okDir = join(tmp, 'ok');
      mkdirSync(okDir);
      writeFileSync(join(okDir, 'index.html'), `<html><head>${csp}</head><body><a href="${ctaUrl}" target="_blank" rel="noopener noreferrer">Subscribe</a></body></html>`);
      expect(scanDir(okDir).violations).toEqual([]);

      const badScriptDir = join(tmp, 'bad-script');
      mkdirSync(badScriptDir);
      writeFileSync(join(badScriptDir, 'index.html'), `<html><head>${csp}</head><script src="${ctaUrl}"></script></html>`);
      expect(scanDir(badScriptDir).violations.length).toBeGreaterThan(0);

      const badOtherLinkDir = join(tmp, 'bad-link');
      mkdirSync(badOtherLinkDir);
      writeFileSync(join(badOtherLinkDir, 'index.html'), `<html><head>${csp}</head><body><a href="https://evil.example.net/">x</a></body></html>`);
      expect(scanDir(badOtherLinkDir).violations.length).toBeGreaterThan(0);
    });

    it('index.html 含正確 CTA 屬性、@netopsweekly 品牌且不含其他組織名稱', () => {
      const html = readFileSync(join(root, 'index.html'), 'utf8');
      expect(html).toContain('href="https://netopsweekly.substack.com/subscribe?utm_source=net-redact&utm_medium=tool"');
      expect(html).toContain('target="_blank"');
      expect(html).toContain('rel="noopener noreferrer"');
      expect(html).toContain('@netopsweekly');
      expect(html).not.toMatch(/ExampleCorp/i);
    });
  });
});
