import { describe, expect, it } from 'vitest';
import { sanitize, scanLeaks } from '../src/engine';
import { expectRoundTrip } from './helpers';

/** 脫敏輸出不得含任何秘密片段，且仍可完整還原；漏遮掃描不得再報明文。 */
function check(input: string, secrets: string[], opts = {}) {
  const res = expectRoundTrip(input, opts);
  for (const s of secrets) expect(res.output, `leaked: ${s}`).not.toContain(s);
  const leaks = scanLeaks(res.output, res.outSpans, { keepPublicDns: false });
  expect(leaks.filter((l) => l.kind === 'plaintext-secret')).toEqual([]);
  return res;
}

describe('驗收 3：跨行與深層密文', () => {
  describe('FortiGate', () => {
    it('跨多行 ENC 密文整段遮蔽，且不吞掉下一個 set', () => {
      const input = [
        'config vpn ipsec phase1-interface',
        '    edit "vpn1"',
        '        set psksecret ENC AAAAAAAAAAAAAAAA1111111111',
        'BBBBBBBBBBBBBBBB2222222222',
        'CCCCCCCCCC3333==',
        '        set peerid "peerx"',
        '    next',
        'end',
        '',
      ].join('\n');
      const res = check(input, ['AAAAAAAA', 'BBBBBBBB', 'CCCCCCCC', '1111111', '2222222', '3333==', 'ENC']);
      expect(res.output).toContain('set psksecret SECRET_01\n');
      expect(res.output).toContain('        set peerid ');
      expect(res.output).toContain('    next\nend\n');
    });

    it('單行 ENC（password/passwd/psksecret/secret/auth-pwd/priv-pwd）', () => {
      const input = [
        'set password ENC SH2one111111111111111111==',
        'set passwd ENC SH2two222222222222222222==',
        'set psksecret ENC SH2three33333333333333==',
        'set secret ENC SH2four4444444444444444==',
        'set auth-pwd ENC SH2five555555555555555==',
        'set priv-pwd ENC SH2six66666666666666666==',
        'set passphrase ENC SH2seven777777777777==',
        'set key ENC SH2eight88888888888888==',
      ].join('\n');
      const res = check(input, ['SH2']);
      expect(res.output.split('\n').every((l) => /^set \S+ SECRET_\d\d$/.test(l))).toBe(true);
    });

    it('CRLF 與檔案結尾沒有換行的 ENC', () => {
      const crlf = 'set psksecret ENC SH2crlfAAAAAAAAAA\r\nBBBBBBBBBBBB==\r\nset x 1\r\n';
      const r1 = check(crlf, ['SH2crlf', 'BBBBBBBB']);
      expect(r1.output).toBe('set psksecret SECRET_01\r\nset x 1\r\n');
      const eof = 'set password ENC SH2eofCCCCCCCCCCCC==';
      expect(check(eof, ['SH2eof']).output).toBe('set password SECRET_01');
    });

    it('明文密碼、set private-key 多行 PEM、SNMP community、hostname、alias', () => {
      const input = [
        'config system global',
        '    set hostname "corp-fgt-01"',
        'end',
        'config system interface',
        '    edit "wan1"',
        '        set alias "Customer Uplink"',
        '    next',
        'end',
        'config user local',
        '    edit "u1"',
        '        set passwd "PlainTextPw!9"',
        '    next',
        'end',
        'config system snmp community',
        '    edit 1',
        '        set name "secretCommunityName"',
        '    next',
        'end',
        'config vpn certificate local',
        '    edit "c1"',
        '        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----',
        'MIIFHzBJBgkqhkiG9w0BBQ0wPDAbBgkqhkiG9w0BBQwwDgQIAAAAAAAAAAAAAgIC',
        'ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ',
        '-----END ENCRYPTED PRIVATE KEY-----"',
        '    next',
        'end',
        '',
      ].join('\n');
      const res = check(input, ['corp-fgt-01', 'Customer Uplink', 'PlainTextPw!9', 'secretCommunityName', 'MIIFHz', 'ZZZZZZZZ']);
      expect(res.output).not.toContain('-----BEGIN');
      expect(res.output).not.toContain('PRIVATE KEY');
    });
  });

  describe('Cisco', () => {
    it('BGP / OSPF / HSRP / SNMPv3 / TACACS / RADIUS / IKEv2 / isakmp / enable / username / SNMP', () => {
      const input = [
        'enable secret 9 $9$ENABLEsecretHASH$aaaaaaaaaaaaaaaaaaaaaa',
        'enable password 7 ENABLEPW7HASHxyz',
        'username admin privilege 15 secret 9 $9$USERhash$bbbbbbbbbbbbbbbbbb',
        'username lab password 0 LabPlainPw',
        'snmp-server community PubCommStr RO',
        'snmp-server host 10.9.9.9 version 2c TrapCommStr',
        'snmp-server user u1 g1 v3 auth sha AuthPassPhrase1 priv aes 128 PrivPassPhrase2',
        'router bgp 65000',
        ' neighbor 10.0.0.2 password 7 BGPNEIGHBORPW',
        ' neighbor 10.0.0.3 password PlainBgpPw',
        'interface Gi0/0',
        ' ip ospf message-digest-key 1 md5 7 OSPFMD5KEY1',
        ' ip ospf authentication-key OSPFAUTHKEY2',
        ' standby 1 authentication md5 key-string 7 HSRPKEYSTR3',
        'tacacs server T1',
        ' address ipv4 10.9.9.8',
        ' key 7 TACACSKEY4',
        'tacacs-server host 10.9.9.7 key TACACSKEY5',
        'radius-server host 10.9.9.6 key RADIUSKEY6',
        'crypto ikev2 keyring KR',
        ' peer P1',
        '  pre-shared-key local IKELOCALKEY7',
        '  pre-shared-key remote IKEREMOTEKEY8',
        'crypto isakmp key ISAKMPKEY9 address 10.9.9.5',
        'aaa-server AS (inside) host 10.9.9.4',
        ' key ASAAAAKEY10',
        'line vty 0 4',
        ' password 7 LINEVTYPW11',
        '',
      ].join('\n');
      const secrets = [
        'ENABLEsecretHASH', 'ENABLEPW7HASHxyz', 'USERhash', 'LabPlainPw', 'PubCommStr', 'TrapCommStr',
        'AuthPassPhrase1', 'PrivPassPhrase2', 'BGPNEIGHBORPW', 'PlainBgpPw', 'OSPFMD5KEY1', 'OSPFAUTHKEY2',
        'HSRPKEYSTR3', 'TACACSKEY4', 'TACACSKEY5', 'RADIUSKEY6', 'IKELOCALKEY7', 'IKEREMOTEKEY8',
        'ISAKMPKEY9', 'ASAAAAKEY10', 'LINEVTYPW11',
      ];
      const res = check(input, secrets);
      // 關鍵字與 type 數字保留，只替換值
      expect(res.output).toMatch(/^enable secret 9 SECRET_\d\d$/m);
      expect(res.output).toMatch(/^ neighbor LAN_[A-Z]+_H2 password 7 SECRET_\d\d$/m);
    });

    it('key chain 的 key id 與 key chain 名稱不被誤遮', () => {
      const t = 'key chain KC\n key 1\n  key-string 7 KEYCHAINSTR\ninterface Gi0/0\n';
      const res = check(t, ['KEYCHAINSTR']);
      expect(res.output).toContain('key chain KC\n key 1\n');
    });

    it('hostname、ip domain-name、interface description', () => {
      const input = [
        'hostname ACME-HQ-CORE1',
        'ip domain-name acme-internal.example.com',
        'interface Gi0/1',
        ' description Link to Customer FooBar Ltd',
        '',
      ].join('\n');
      const res = check(input, ['ACME-HQ-CORE1', 'acme-internal', 'FooBar']);
      expect(res.output).toContain('hostname HOST_01\n');
      expect(res.output).toContain('ip domain-name DOMAIN_01\n');
      expect(res.output).toContain(' description DESC_01\n');
      // description 開關關閉時保留
      const off = sanitize(input, { maskDescription: false }).output;
      expect(off).toContain('Link to Customer FooBar Ltd');
    });

    it('hostname 在全文其他位置（如 prompt、log）也一併遮蔽', () => {
      const input = 'hostname edge-rtr-77\n%SYS-5-RESTART: edge-rtr-77 reloaded\nedge-rtr-77#show run\n';
      const res = check(input, ['edge-rtr-77']);
      expect(res.output.match(/HOST_01/g)?.length).toBe(3);
    });

    it('多行 PEM 私鑰（含 RSA / EC / ENCRYPTED 與一般）整塊遮蔽為 PEM_KEY_nn', () => {
      const pem = (kind: string, body: string) =>
        `-----BEGIN ${kind}-----\n${body}\n10.1.1.1 inside body\n-----END ${kind}-----`;
      const input = [
        'crypto key import rsa KEY1 pem terminal',
        pem('RSA PRIVATE KEY', 'MIIEowIBAAKCAQEAxxxxPEMBODYONE'),
        'quit',
        pem('EC PRIVATE KEY', 'MHcCAQEEIPEMBODYTWO'),
        pem('PRIVATE KEY', 'MIIEvQIBADANBgkqPEMBODYTHREE'),
        pem('ENCRYPTED PRIVATE KEY', 'MIIFHzBJBgkPEMBODYFOUR'),
        '-----BEGIN CERTIFICATE-----\nPUBLICCERTBODY\n-----END CERTIFICATE-----',
        '',
      ].join('\n');
      const res = check(input, ['PEMBODYONE', 'PEMBODYTWO', 'PEMBODYTHREE', 'PEMBODYFOUR', 'BEGIN RSA', 'inside body']);
      expect(res.output.match(/PEM_KEY_0\d/g)?.length).toBe(4);
      // 憑證（非私鑰）不屬於密文範圍
      expect(res.output).toContain('PUBLICCERTBODY');
    });
  });

  describe('Palo Alto', () => {
    it('XML 密文標籤與 -AQ== 加密值零漏遮', () => {
      const input = [
        '<config>',
        '  <hostname>pa-fw-secret-name</hostname>',
        '  <phash>-AQ==PHASHAAAAAAAAAAAAA/+bbbb==</phash>',
        '  <key>-AQ==KEYCCCCCCCCCCCCCCCC==</key>',
        '  <secret>-AQ==SECRETDDDDDDDDDDDD==</secret>',
        '  <bind-password>-AQ==BINDEEEEEEEEEEE==</bind-password>',
        '  <authpwd>-AQ==AUTHFFFFFFFFFFFF==</authpwd>',
        '  <privpwd>-AQ==PRIVGGGGGGGGGGGG==</privpwd>',
        '  <pre-shared-key>PlainPskInXml</pre-shared-key>',
        '  <shared-secret>PlainSharedSecret</shared-secret>',
        '  <snmp-community-string>PlainSnmpCommunity</snmp-community-string>',
        '  <other>-AQ==ANYWHEREHHHHHHHHHH==</other>',
        '</config>',
        '',
      ].join('\n');
      const secrets = [
        'pa-fw-secret-name', 'PHASHAAAA', 'KEYCCCC', 'SECRETDDDD', 'BINDEEEE', 'AUTHFFFF', 'PRIVGGGG',
        'PlainPskInXml', 'PlainSharedSecret', 'PlainSnmpCommunity', 'ANYWHEREHHHH', '-AQ==',
      ];
      const res = check(input, secrets);
      expect(res.output).toContain('<phash>SECRET_');
    });

    it('set 指令：phash / pre-shared-key / shared-secret / snmp community / hostname', () => {
      const input = [
        'set deviceconfig system hostname pa-secret-host',
        'set mgt-config users admin phash $1$abcd$HASHEDVALUE123',
        'set network ike gateway g1 authentication pre-shared-key key -AQ==SETPSKIIIIIIIIII==',
        'set shared server-profile radius r1 server s1 secret RadiusSharedSecret1',
        'set deviceconfig system snmp-setting snmpv2c snmp-community-string SnmpCommSet2',
        '',
      ].join('\n');
      check(input, ['pa-secret-host', 'HASHEDVALUE123', 'SETPSKIIII', 'RadiusSharedSecret1', 'SnmpCommSet2']);
    });
  });

  describe('Generic', () => {
    it('key=value、Bearer、API key', () => {
      const input = [
        'login password=hunter2pw token=abcTOKEN123 user=bob',
        'api_key: "sk-live-0123456789abcdefghij"',
        'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payloadpart.sigpart',
        'aws AKIAIOSFODNN7EXAMPLE',
        '',
      ].join('\n');
      const res = check(input, ['hunter2pw', 'abcTOKEN123', 'sk-live-0123', 'eyJhbGci', 'AKIAIOSFODNN7EXAMPLE']);
      expect(res.output).toContain('user=bob');
    });
  });
});
