import { expect } from 'vitest';
import { restore, sanitize, type Options, type SanitizeResult } from '../src/engine';

/** 脫敏後再還原，必須與原文完全相等。 */
export function expectRoundTrip(input: string, opts: Partial<Options> = {}): SanitizeResult {
  const res = sanitize(input, opts);
  const back = restore(res.output, res.entries);
  expect(back.output).toBe(input);
  return res;
}

export function prefix24(ip: string): string {
  return ip.split('.').slice(0, 3).join('.');
}

/** 可重現的偽隨機數（mulberry32）。 */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
