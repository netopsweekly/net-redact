/** 由程式產生 33 個合法連續 bit 的 subnet mask 與其 bitwise NOT 的 wildcard mask。 */

function toDotted(n: number): string {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export const SUBNET_MASKS: string[] = Array.from({ length: 33 }, (_, bits) =>
  toDotted(bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0),
);

export const WILDCARD_MASKS: string[] = Array.from({ length: 33 }, (_, bits) =>
  toDotted(bits === 0 ? 0xffffffff : ~(0xffffffff << (32 - bits)) >>> 0),
);

const MASK_SET = new Set<string>([...SUBNET_MASKS, ...WILDCARD_MASKS]);

export function isMaskLike(ip: string): boolean {
  return MASK_SET.has(ip);
}
