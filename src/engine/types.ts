export type Category =
  | 'IP'
  | 'IPV6'
  | 'MAC'
  | 'HOST'
  | 'DOMAIN'
  | 'FQDN'
  | 'EMAIL'
  | 'USER'
  | 'SECRET'
  | 'PEM'
  | 'KEY'
  | 'DICT'
  | 'DESC';

export const CATEGORIES: Category[] = [
  'IP',
  'IPV6',
  'MAC',
  'HOST',
  'DOMAIN',
  'FQDN',
  'EMAIL',
  'USER',
  'SECRET',
  'PEM',
  'KEY',
  'DICT',
  'DESC',
];

export type IpMode = 'readable' | 'fake';
export type Vendor = 'auto' | 'cisco' | 'fortigate' | 'paloalto' | 'iis' | 'syslog';

export interface Options {
  ipMode: IpMode;
  vendor: Vendor;
  /** 保留公開 DNS（8.8.8.8、1.1.1.1 等）不遮；預設 false（會遮）。 */
  keepPublicDns: boolean;
  /** MAC 保留前 3 byte OUI；預設 false（全遮）。 */
  macKeepOui: boolean;
  /** 遮蔽 interface description / alias；預設 true。 */
  maskDescription: boolean;
  /** 自訂字典（每項一個詞，純字面、不分大小寫）。 */
  dictionary: string[];
}

export const DEFAULT_OPTIONS: Options = {
  ipMode: 'readable',
  vendor: 'auto',
  keepPublicDns: false,
  macKeepOui: false,
  maskDescription: true,
  dictionary: [],
};

/** 規則回傳的原始區間（半開區間 [start, end)），原文由 text.slice 取得。 */
export interface RawSpan {
  start: number;
  end: number;
  category: Category;
}

export interface MapEntry {
  token: string;
  original: string;
  category: Category;
}

/** 脫敏輸出中，代號所在位置（供高亮對照）。 */
export interface OutSpan {
  start: number;
  end: number;
  token: string;
  category: Category;
}

export interface CategoryStat {
  category: Category;
  unique: number;
  occurrences: number;
}

export interface SanitizeResult {
  output: string;
  entries: MapEntry[];
  outSpans: OutSpan[];
  stats: CategoryStat[];
  ipMode: IpMode;
  /** Auto 模式偵測出的廠牌（僅供 UI 顯示）。 */
  detectedVendor: Exclude<Vendor, 'auto'> | 'unknown';
}

export interface LeakFinding {
  kind: 'public-ip' | 'plaintext-secret' | 'high-entropy';
  /** 1-based 行號 */
  line: number;
  /** 於輸出全文中的絕對位置 */
  start: number;
  end: number;
  text: string;
}
