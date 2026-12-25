import { isMaskLike } from './masks';
import type { IpMode } from './types';

export class PoolExhaustedError extends Error {
  readonly pool: 'public' | 'private';
  constructor(pool: 'public' | 'private') {
    super(`Fake-IP pool exhausted (${pool}). Switch to readable-token mode.`);
    this.name = 'PoolExhaustedError';
    this.pool = pool;
  }
}

export interface Ipv4Hit {
  start: number;
  end: number;
  ip: string;
  /** 因版本號上下文而略過（不當 IP） */
  versionContext: boolean;
}

// 嚴格 0–255、無前導零；前後不可接英數底線，前面不可是「數字.」、後面不可是「.數字」（OID／版本號）。
const OCT = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_SRC = `(?<![A-Za-z0-9_]|\\d\\.)${OCT}(?:\\.${OCT}){3}(?![A-Za-z0-9_]|\\.\\d)`;

const VERSION_CTX =
  /\b(?:version|ver|release|firmware|fw|software|sw|build|image|rev|revision|ios|ios-xe|ios-xr|fortios|pan-os|panos|nx-os|junos|asa|asdm|oid|snmp-server[ \t]+view[ \t]+\S+)[\s:=#-]*$/i;

/** 找出文中所有「看起來像 IPv4」的候選（含上下文判定為版本號者）。 */
export function findIpv4(text: string): Ipv4Hit[] {
  const re = new RegExp(IPV4_SRC, 'g');
  const out: Ipv4Hit[] = [];
  for (const m of text.matchAll(re)) {
    const start = m.index ?? 0;
    const before = text.slice(Math.max(0, start - 24), start);
    out.push({
      start,
      end: start + m[0].length,
      ip: m[0],
      versionContext: VERSION_CTX.test(before),
    });
  }
  return out;
}

export type IpClass = 'lan' | 'pub' | 'skip';

export function parseOctets(ip: string): number[] {
  return ip.split('.').map(Number);
}

/** skip：mask/wildcard、0/8、127/8、169.254/16、組播 224/4、255.255.255.255。 */
export function classifyIp(ip: string): IpClass {
  if (isMaskLike(ip)) return 'skip';
  const [a, b] = parseOctets(ip);
  if (a === 0 || a === 127) return 'skip';
  if (a === 169 && b === 254) return 'skip';
  if (a >= 224 && a <= 239) return 'skip';
  if (a === 10) return 'lan';
  if (a === 172 && b >= 16 && b <= 31) return 'lan';
  if (a === 192 && b === 168) return 'lan';
  return 'pub';
}

export const PUBLIC_DNS = new Set([
  '8.8.8.8',
  '8.8.4.4',
  '1.1.1.1',
  '1.0.0.1',
  '9.9.9.9',
  '208.67.222.222',
  '208.67.220.220',
]);

/** 0→A … 25→Z、26→AA、27→AB …（Excel 欄名）。 */
export function excelName(index: number): string {
  let n = index + 1;
  let s = '';
  while (n > 0) {
    const r = (n - 1) % 26;
    s = String.fromCharCode(65 + r) + s;
    n = Math.floor((n - 1) / 26);
  }
  return s;
}

function* publicPool(): Generator<string> {
  yield '192.0.2';
  yield '198.51.100';
  yield '203.0.113';
  for (const b of [18, 19]) for (let c = 0; c < 256; c++) yield `198.${b}.${c}`;
}

function* privatePool(): Generator<string> {
  for (let b = 64; b < 128; b++) for (let c = 0; c < 256; c++) yield `100.${b}.${c}`;
}

export const PUBLIC_POOL_SIZE = 3 + 512;
export const PRIVATE_POOL_SIZE = 64 * 256;

/**
 * 依「/24」歸組分配代號。同一 IP 永遠對應同一代號；末碼永遠原樣保留
 * （含 .0、.255）。假 IP 模式會避開原文已出現的所有 /24。
 */
export class IpAllocator {
  private readonly groups = new Map<string, string>();
  private readonly counters = { lan: 0, pub: 0 };
  private readonly pubPool = publicPool();
  private readonly lanPool = privatePool();

  constructor(
    private readonly mode: IpMode,
    /** 原文出現過的 /24 前綴集合（"a.b.c"） */
    private readonly usedPrefixes: Set<string>,
  ) {}

  tokenFor(ip: string, kind: 'lan' | 'pub'): string {
    const o = parseOctets(ip);
    const prefix = `${o[0]}.${o[1]}.${o[2]}`;
    const key = `${kind}:${prefix}`;
    let label = this.groups.get(key);
    if (label === undefined) {
      label = this.mode === 'readable' ? this.nextReadable(kind) : this.nextFake(kind);
      this.groups.set(key, label);
    }
    return this.mode === 'readable' ? `${label}_H${o[3]}` : `${label}.${o[3]}`;
  }

  private nextReadable(kind: 'lan' | 'pub'): string {
    const i = this.counters[kind]++;
    return kind === 'lan' ? `LAN_${excelName(i)}` : `PUB_NET${i + 1}`;
  }

  private nextFake(kind: 'lan' | 'pub'): string {
    const pool = kind === 'lan' ? this.lanPool : this.pubPool;
    for (;;) {
      const r = pool.next();
      if (r.done) throw new PoolExhaustedError(kind === 'lan' ? 'private' : 'public');
      if (!this.usedPrefixes.has(r.value)) return r.value;
    }
  }
}

export function prefix24(ip: string): string {
  const o = ip.split('.');
  return `${o[0]}.${o[1]}.${o[2]}`;
}
