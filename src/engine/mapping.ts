import { CATEGORIES, type Category, type IpMode, type MapEntry } from './types';

export const SCHEMA_VERSION = 1;

export interface MappingFile {
  schemaVersion: number;
  ipMode: IpMode;
  entries: MapEntry[];
}

export type MappingErrorCode = 'invalid-json' | 'schema-version' | 'ip-mode' | 'entries';

export class MappingError extends Error {
  readonly code: MappingErrorCode;
  constructor(code: MappingErrorCode, message: string) {
    super(message);
    this.name = 'MappingError';
    this.code = code;
  }
}

/** 匯出內容為真實值明文（不加密），UI 須於匯出時顯示醒目警告。 */
export function exportMapping(entries: MapEntry[], ipMode: IpMode): string {
  const file: MappingFile = { schemaVersion: SCHEMA_VERSION, ipMode, entries };
  return JSON.stringify(file, null, 2);
}

export function importMapping(json: string): MappingFile {
  let raw: unknown;
  try {
    raw = JSON.parse(json);
  } catch {
    throw new MappingError('invalid-json', 'Not valid JSON.');
  }
  if (typeof raw !== 'object' || raw === null) throw new MappingError('invalid-json', 'Not a mapping object.');
  const o = raw as Record<string, unknown>;
  if (o.schemaVersion !== SCHEMA_VERSION) {
    throw new MappingError('schema-version', `Unsupported schemaVersion: ${String(o.schemaVersion)}`);
  }
  if (o.ipMode !== 'readable' && o.ipMode !== 'fake') {
    throw new MappingError('ip-mode', `Invalid ipMode: ${String(o.ipMode)}`);
  }
  if (!Array.isArray(o.entries)) throw new MappingError('entries', 'entries must be an array.');
  const entries: MapEntry[] = o.entries.map((e, i) => {
    const r = e as Record<string, unknown>;
    if (
      typeof r !== 'object' ||
      r === null ||
      typeof r.token !== 'string' ||
      r.token === '' ||
      typeof r.original !== 'string' ||
      !CATEGORIES.includes(r.category as Category)
    ) {
      throw new MappingError('entries', `Invalid entry at index ${i}.`);
    }
    return { token: r.token, original: r.original, category: r.category as Category };
  });
  return { schemaVersion: SCHEMA_VERSION, ipMode: o.ipMode, entries };
}
