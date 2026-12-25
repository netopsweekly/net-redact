import { describe, expect, it } from 'vitest';
import {
  DEFAULT_OPTIONS,
  addDictionaryTerm,
  checkSelection,
  restore,
  sanitize,
  sanitizeWithExtraTerm,
  scanLeaks,
} from '../src/engine';

const input = [
  'hostname r1',
  'interface Gi0/0',
  ' ip address 10.1.1.1 255.255.255.0',
  'note blob Zk3Jx9QwT7vB2nL8mR4pYc6D end',
  'site Zebra-Plant is at 10.1.1.9',
  '',
].join('\n');

describe('反白一鍵補遮（從原始輸入重跑）', () => {
  it('漏遮掃描找得到高熵字串；補遮後消失，且 round-trip 完整', () => {
    const first = sanitize(input);
    const leaks = scanLeaks(first.output, first.outSpans, { keepPublicDns: false });
    const hit = leaks.find((l) => l.kind === 'high-entropy');
    expect(hit?.text).toBe('Zk3Jx9QwT7vB2nL8mR4pYc6D');

    const check = checkSelection(hit!.text, input, first.entries);
    expect(check.ok).toBe(true);
    const second = sanitizeWithExtraTerm(input, DEFAULT_OPTIONS, hit!.text);
    expect(second.output).not.toContain('Zk3Jx9');
    expect(scanLeaks(second.output, second.outSpans, { keepPublicDns: false }).filter((l) => l.kind === 'high-entropy')).toEqual([]);
    expect(restore(second.output, second.entries).output).toBe(input);
  });

  it('結果與「直接把詞加入字典後重跑原文」完全一致，對照表不錯亂', () => {
    const direct = sanitize(input, { dictionary: ['Zebra-Plant'] });
    const viaReinforce = sanitizeWithExtraTerm(input, { ...DEFAULT_OPTIONS }, 'Zebra-Plant');
    expect(viaReinforce).toEqual(direct);
    // 既有代號編號不被打亂：IP、HOST 皆與補遮前一致
    const before = sanitize(input);
    for (const e of before.entries.filter((x) => x.category === 'IP' || x.category === 'HOST')) {
      expect(viaReinforce.entries).toContainEqual(e);
    }
  });

  it('連續多次補遮：每次都從原始輸入重跑，代號不會出現「代號套代號」', () => {
    let opts = { ...DEFAULT_OPTIONS };
    let res = sanitize(input, opts);
    for (const term of ['Zebra-Plant', 'Zk3Jx9QwT7vB2nL8mR4pYc6D']) {
      opts = addDictionaryTerm(opts, term);
      res = sanitize(input, opts);
    }
    expect(res.output).not.toMatch(/DICT_\d\d.*DICT_\d\d.*DICT_\d\d/s);
    expect(res.entries.filter((e) => e.category === 'DICT').map((e) => e.original)).toEqual([
      'Zk3Jx9QwT7vB2nL8mR4pYc6D',
      'Zebra-Plant',
    ].sort((a, b) => input.indexOf(a) - input.indexOf(b)));
    expect(restore(res.output, res.entries).output).toBe(input);
  });

  it('checkSelection：空白、跨行、涵蓋既有代號、不在原文皆拒絕', () => {
    const res = sanitize(input);
    expect(checkSelection('a', input, res.entries)).toEqual({ ok: false, reason: 'empty' });
    expect(checkSelection('   ', input, res.entries)).toEqual({ ok: false, reason: 'empty' });
    expect(checkSelection('line1\nline2', input, res.entries)).toEqual({ ok: false, reason: 'multiline' });
    expect(checkSelection('address LAN_A_H1 255', input, res.entries)).toEqual({ ok: false, reason: 'overlaps-token' });
    expect(checkSelection('not-in-input', input, res.entries)).toEqual({ ok: false, reason: 'not-in-input' });
    expect(checkSelection('  Zebra-Plant  ', input, res.entries)).toEqual({ ok: true, term: 'Zebra-Plant' });
  });

  it('addDictionaryTerm 不重複加入（不分大小寫）', () => {
    const o = addDictionaryTerm({ ...DEFAULT_OPTIONS, dictionary: ['Acme'] }, 'ACME');
    expect(o.dictionary).toEqual(['Acme']);
  });
});

describe('自訂字典', () => {
  it('不分大小寫、長詞優先、同詞共用同一代號、還原用首次出現的原文', () => {
    const t = 'Acme-Corp and ACME and acme-corp-hq x\n';
    const res = sanitize(t, { dictionary: ['acme', 'acme-corp'] });
    expect(res.output).toBe('DICT_01 and DICT_02 and DICT_01-hq x\n');
    expect(res.entries.map((e) => e.original)).toEqual(['Acme-Corp', 'ACME']);
    // 兩次 Acme-Corp 大小寫不同 → 共用代號
    const t2 = 'Acme-Corp acme-corp ACME-CORP\n';
    const r2 = sanitize(t2, { dictionary: ['acme-corp'] });
    expect(r2.output).toBe('DICT_01 DICT_01 DICT_01\n');
    expect(restore(r2.output, r2.entries).output).toBe('Acme-Corp Acme-Corp Acme-Corp\n');
  });

  it('純字面比對（不是 regex）且僅整詞比對', () => {
    const res = sanitize('a.b axb a.b.c\n', { dictionary: ['a.b'] });
    expect(res.output).toBe('DICT_01 axb DICT_01.c\n');
    expect(sanitize('XACMEY ACME\n', { dictionary: ['acme'] }).output).toBe('XACMEY DICT_01\n');
  });

  it('字典優先於通用規則（階段 2 先於階段 3）', () => {
    const res = sanitize('site TPE-01 uses 10.1.1.1\n', { dictionary: ['TPE-01'] });
    expect(res.output).toBe('site DICT_01 uses LAN_A_H1\n');
  });
});
