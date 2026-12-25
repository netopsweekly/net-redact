import { describe, expect, it } from 'vitest';
import { SUBNET_MASKS, WILDCARD_MASKS, isMaskLike, sanitize } from '../src/engine';

const same = (s: string, opts = {}) => expect(sanitize(s, opts).output).toBe(s);

describe('驗收 2：防誤遮', () => {
  it('由程式產生 33 個 subnet mask 與 33 個 wildcard mask', () => {
    expect(SUBNET_MASKS).toHaveLength(33);
    expect(WILDCARD_MASKS).toHaveLength(33);
    expect(SUBNET_MASKS).toContain('255.255.255.0');
    expect(SUBNET_MASKS).toContain('255.255.255.252');
    expect(SUBNET_MASKS).toContain('128.0.0.0');
    expect(WILDCARD_MASKS).toContain('0.0.0.7');
    expect(WILDCARD_MASKS).toContain('0.0.15.255');
    expect(WILDCARD_MASKS).toContain('0.0.0.255');
    for (let i = 0; i < 33; i++) {
      const m = SUBNET_MASKS[i].split('.').map(Number);
      const w = WILDCARD_MASKS[i].split('.').map(Number);
      m.forEach((o, k) => expect((~o & 255) === w[k]).toBe(true));
    }
  });

  it.each([...SUBNET_MASKS, ...WILDCARD_MASKS])('mask／wildcard %s 不被遮', (m) => {
    expect(isMaskLike(m)).toBe(true);
    same(`ip address 10.1.1.1 ${m}`.replace('10.1.1.1', 'HOSTPLACEHOLDER'));
    same(`mask ${m}`);
    same(`access-list 10 permit 10.0.0.0 ${m}`.replace('10.0.0.0', 'NETPLACEHOLDER'));
  });

  it('mask 旁的主機 IP 仍被遮，mask 本身保留', () => {
    expect(sanitize('ip address 10.1.1.1 255.255.255.0\n').output).toBe('ip address LAN_A_H1 255.255.255.0\n');
    expect(sanitize('access-list 101 permit ip 10.1.1.0 0.0.0.7 any\n').output).toBe(
      'access-list 101 permit ip LAN_A_H0 0.0.0.7 any\n',
    );
    expect(sanitize('network 10.1.8.0 0.0.15.255 area 0\n').output).toBe('network LAN_A_H0 0.0.15.255 area 0\n');
  });

  it('SNMP OID 不被遮', () => {
    same('snmp-server view V1 1.3.6.1.4.1.9.9.13 included\n');
    same('OID: .1.3.6.1.4.1.9.9.13.1.3.1.3\n');
    same('iso.3.6.1.2.1.1.1.0 = STRING\n');
    same('1.3.6.1.4.1.9.1.1208\n');
    same('snmp-server view MIB 1.3.6.1 included\n'); // 4 段 OID，靠上下文判定
  });

  it('韌體／軟體版本號不被遮', () => {
    same('FortiOS v7.4.3.1 build2573\n');
    same('version 7.4.3.1\n');
    same('Firmware: 7.4.3.1\n');
    same('PAN-OS 11.0.2.1\n');
    same('system image 15.2.4.1\n');
    same('Cisco IOS Software, Version 17.9.4.2\n');
    same('sw-ver=v7.4.3.1\n');
  });

  it('設定檔檔名不被誤遮為 FQDN', () => {
    same('boot system flash:isr4300-universalk9.17.09.01.SPA.bin\n');
    same('copy running-config flash:backup.cfg\n');
    same('load config.xml\n');
    same('archive path flash:startup.conf\n');
    same('logging file system.log\n');
    same('more notes.txt\n');
    same('isr4300.bin config.xml backup.cfg\n');
  });

  it('0.0.0.0、127.0.0.1、255.255.255.255、link-local、組播不被遮', () => {
    same('ip route 0.0.0.0 0.0.0.0 Null0\n');
    same('listen 127.0.0.1:8080\n');
    same('broadcast 255.255.255.255\n');
    same('addr 169.254.10.20\n');
    same('ospf hello 224.0.0.5 and 224.0.0.6\n');
  });

  it('前導零與非法八位元不當 IP', () => {
    same('x 010.001.001.001\n');
    same('x 300.1.1.1\n');
    same('x 1.2.3\n');
  });

  it('公開 DNS：預設會遮；開關開啟時保留（也適用 1.1.1.1）', () => {
    const t = 'name-server 8.8.8.8 1.1.1.1 9.9.9.9\n';
    expect(sanitize(t).output).not.toContain('8.8.8.8');
    expect(sanitize(t).output).not.toContain('1.1.1.1');
    same(t, { keepPublicDns: true });
    // 非白名單公網仍被遮
    expect(sanitize('8.8.8.8 203.0.113.5\n', { keepPublicDns: true }).output).toBe('8.8.8.8 PUB_NET1_H5\n');
  });

  it('ip 與其後 /prefix、埠號、句點等標點仍可正確辨識', () => {
    expect(sanitize('see 10.1.1.1.\n').output).toBe('see LAN_A_H1.\n');
    expect(sanitize('10.1.1.1:443\n').output).toBe('LAN_A_H1:443\n');
    expect(sanitize('(10.1.1.1)\n').output).toBe('(LAN_A_H1)\n');
  });
});
