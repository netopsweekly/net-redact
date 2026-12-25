import { describe, expect, it } from 'vitest';
import { restore, sanitize, type MapEntry } from '../src/engine';

const e = (token: string, original: string): MapEntry => ({ token, original, category: 'IP' });

describe('驗收 4：還原防互咬', () => {
  it('LAN_A_H1 與 LAN_A_H10 / H100 互不咬壞', () => {
    const map = [e('LAN_A_H1', '10.1.1.1'), e('LAN_A_H10', '10.1.1.10')];
    const r = restore('LAN_A_H10 then LAN_A_H1 then LAN_A_H100 then LAN_A_H1', map);
    expect(r.output).toBe('10.1.1.10 then 10.1.1.1 then LAN_A_H100 then 10.1.1.1');
    expect(r.count).toBe(3);
  });

  it('對照表順序無關（H1 排在 H10 前也一樣）', () => {
    const a = restore('LAN_A_H10', [e('LAN_A_H1', 'x1'), e('LAN_A_H10', 'x10')]);
    const b = restore('LAN_A_H10', [e('LAN_A_H10', 'x10'), e('LAN_A_H1', 'x1')]);
    expect(a.output).toBe('x10');
    expect(b.output).toBe('x10');
  });

  it('假 IP：192.0.2.1 與 192.0.2.10 互不咬壞，且句尾句點允許', () => {
    const map = [e('192.0.2.1', '10.1.1.1'), e('192.0.2.10', '10.1.1.10')];
    const r = restore('ping 192.0.2.1, then 192.0.2.10. Not 192.0.2.100 or 1192.0.2.1 or 192.0.2.1.5', map);
    expect(r.output).toBe('ping 10.1.1.1, then 10.1.1.10. Not 192.0.2.100 or 1192.0.2.1 or 192.0.2.1.5');
    expect(r.count).toBe(2);
  });

  it('不鏈式覆寫：還原結果不會再被當成代號掃描', () => {
    const map = [e('192.0.2.1', '192.0.2.10'), e('192.0.2.10', '10.9.9.9'), e('LAN_A_H1', 'LAN_A_H2'), e('LAN_A_H2', 'zzz')];
    expect(restore('192.0.2.1 192.0.2.10', map).output).toBe('192.0.2.10 10.9.9.9');
    expect(restore('LAN_A_H1 LAN_A_H2', map).output).toBe('LAN_A_H2 zzz');
  });

  it('容忍反引號、括號、大小寫變動與 Markdown 轉義底線', () => {
    const map = [e('LAN_A_H1', '10.1.1.1')];
    const r = restore('`LAN_A_H1` (lan_a_h1) [Lan_A_H1] "LAN_A_H1" LAN\\_A\\_H1', map);
    expect(r.output).toBe('`10.1.1.1` (10.1.1.1) [10.1.1.1] "10.1.1.1" 10.1.1.1');
    expect(r.count).toBe(5);
  });

  it('多行 Markdown CLI code block 精準還原並計數', () => {
    const map = [e('LAN_A_H1', '10.1.1.1'), e('LAN_A_H10', '10.1.1.10'), e('HOST_01', 'core-sw1'), e('SECRET_01', 'S3cr3t!')];
    const reply = [
      'Try the following on `HOST_01`:',
      '',
      '```cisco',
      'interface Vlan10',
      ' ip address LAN_A_H1 255.255.255.0',
      ' standby 10 ip LAN_A_H10',
      '!',
      'username ops secret 9 SECRET_01',
      'ping LAN_A_H10 source LAN_A_H1',
      '```',
      '',
      'Then check (LAN_A_H1).',
    ].join('\n');
    const r = restore(reply, map);
    expect(r.output).toBe(
      [
        'Try the following on `core-sw1`:',
        '',
        '```cisco',
        'interface Vlan10',
        ' ip address 10.1.1.1 255.255.255.0',
        ' standby 10 ip 10.1.1.10',
        '!',
        'username ops secret 9 S3cr3t!',
        'ping 10.1.1.10 source 10.1.1.1',
        '```',
        '',
        'Then check (10.1.1.1).',
      ].join('\n'),
    );
    expect(r.count).toBe(7);
  });

  it('只還原對照表內的映射；AI 自創或不在表內的代號不動', () => {
    const r = restore('LAN_Z_H9 192.0.2.77 HOST_99', [e('LAN_A_H1', '10.1.1.1')]);
    expect(r.output).toBe('LAN_Z_H9 192.0.2.77 HOST_99');
    expect(r.count).toBe(0);
    expect(restore('LAN_A_H1', []).count).toBe(0);
  });

  it('原文中的特殊正則字元與 $ 不會破壞還原', () => {
    const r = restore('SECRET_01', [{ token: 'SECRET_01', original: 'pa$&ss$1(.*)', category: 'SECRET' }]);
    expect(r.output).toBe('pa$&ss$1(.*)');
  });

  it('端到端：脫敏 → 模擬 AI 改寫格式 → 還原', () => {
    const input = 'interface Gi0/1\n ip address 10.10.20.1 255.255.255.0\nip route 10.10.30.0 255.255.255.0 10.10.20.10\n';
    const res = sanitize(input);
    expect(res.output).toContain('LAN_A_H1');
    expect(res.output).toContain('LAN_A_H10');
    const aiReply = '```\n' + res.output.toLowerCase() + '```\nsee `LAN_A_H10` and (LAN_B_H0).';
    const r = restore(aiReply, res.entries);
    expect(r.output).toContain('10.10.20.1');
    expect(r.output).toContain('see `10.10.20.10` and (10.10.30.0).');
  });

  it('還原只依對照表，不受當前選項影響（匯入的 fake 對照表）', () => {
    const input = 'ip a 10.1.1.1\nip b 198.18.5.5\n';
    const fake = sanitize(input, { ipMode: 'fake' });
    // 即使現在 UI 改成好讀模式，restore 仍只認對照表
    sanitize(input, { ipMode: 'readable' });
    expect(restore(fake.output, fake.entries).output).toBe(input);
  });
});
