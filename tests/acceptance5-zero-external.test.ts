import { execSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
// @ts-expect-error 純 JS 腳本，無型別宣告
import { scanDir } from '../scripts/check-no-external.mjs';

const root = resolve(__dirname, '..');
const dist = join(root, 'dist');

describe('驗收 5：零外連建置檢查', () => {
  it('npm run build 後 dist/ 為單一 index.html，且 0 個外部參考', () => {
    execSync('npm run build', { cwd: root, stdio: 'pipe' });
    expect(readdirSync(dist)).toEqual(['index.html']);
    const report = scanDir(dist);
    expect(report.violations).toEqual([]);
  }, 120000);

  it('CSP 嚴格：default-src none、connect-src none、雜湊吻合內嵌 script/style、無 unsafe-inline', () => {
    const html = readFileSync(join(dist, 'index.html'), 'utf8');
    const csp = html.match(/<meta http-equiv="Content-Security-Policy" content="([^"]*)"/)?.[1] ?? '';
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("connect-src 'none'");
    expect(csp).not.toContain('unsafe-inline');
    expect(csp).not.toContain('unsafe-eval');
    for (const tag of ['script', 'style']) {
      const blocks = [...html.matchAll(new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, 'g'))].map((m) => m[1]);
      expect(blocks.length).toBeGreaterThan(0);
      for (const b of blocks) {
        const h = `'sha256-${createHash('sha256').update(b, 'utf8').digest('base64')}'`;
        expect(csp, `${tag} hash`).toContain(h);
      }
    }
    // 沒有外部 src / href
    expect(html).not.toMatch(/<script[^>]+\bsrc=/i);
    expect(html).not.toMatch(/<link[^>]+\bhref=/i);
  });

  it('dist/index.html 是離線可用的單一檔案（內嵌 JS 與 CSS）', () => {
    const html = readFileSync(join(dist, 'index.html'), 'utf8');
    expect(statSync(join(dist, 'index.html')).size).toBeGreaterThan(10_000);
    expect(html).toMatch(/<script type="module"[^>]*>/);
    expect(html).toMatch(/<style[^>]*>/);
  });
});

describe('check-no-external 本身能抓到外連（負向測試）', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'net-redact-neg-'));
  afterAll(() => rmSync(tmp, { recursive: true, force: true }));

  const csp = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'">`;
  const run = (name: string, html: string) => {
    const dir = join(tmp, name);
    mkdirSync(dir);
    writeFileSync(join(dir, 'index.html'), html);
    return scanDir(dir).violations as Array<{ rule: string }>;
  };

  it('乾淨檔案通過', () => {
    expect(run('clean', `<html><head>${csp}</head><body><script>var a=1;</script></body></html>`)).toEqual([]);
  });
  it.each([
    ['cdn-script', `<html><head>${csp}</head><script src="https://cdn.example.net/x.js"></script></html>`],
    ['font', `<html><head>${csp}<style>@import url(https://fonts.example.net/a.css);</style></head></html>`],
    ['css-url', `<html><head>${csp}<style>a{background:url(//t.example.net/p.png)}</style></head></html>`],
    ['fetch', `<html><head>${csp}</head><script>fetch('x')</script></html>`],
    ['xhr', `<html><head>${csp}</head><script>new XMLHttpRequest()</script></html>`],
    ['ws', `<html><head>${csp}</head><script>new WebSocket('x')</script></html>`],
    ['beacon', `<html><head>${csp}</head><script>navigator.sendBeacon('x')</script></html>`],
    ['no-csp', `<html><head></head><body></body></html>`],
    ['loose-csp', `<html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'; script-src 'unsafe-inline'"></head></html>`],
  ])('偵測到 %s', (name, html) => {
    expect(run(name, html).length).toBeGreaterThan(0);
  });
});

describe('原始碼靜態檢查', () => {
  const walk = (dir: string): string[] =>
    readdirSync(dir).flatMap((n) => {
      const p = join(dir, n);
      return statSync(p).isDirectory() ? walk(p) : [p];
    });
  const srcFiles = walk(join(root, 'src'));

  it('src/ 不含任何網路請求 API 或外部 URL', () => {
    const forbidden = /\b(fetch\s*\(|XMLHttpRequest|WebSocket|EventSource|sendBeacon|importScripts|localStorage|sessionStorage|indexedDB)\b|https?:\/\//;
    for (const f of srcFiles.filter((p) => /\.(ts|json|css|txt)$/.test(p))) {
      expect(readFileSync(f, 'utf8'), f).not.toMatch(forbidden);
    }
  });

  it('src/engine/ 為純 TypeScript，零 DOM 依賴', () => {
    const dom = /\b(document|window|navigator|HTMLElement|localStorage|location)\b/;
    for (const f of srcFiles.filter((p) => p.includes('/engine/'))) {
      const code = readFileSync(f, 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
      expect(code, f).not.toMatch(dom);
    }
  });

  it('package.json 零執行期第三方依賴', () => {
    const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
    expect(pkg.dependencies ?? {}).toEqual({});
    expect(Object.keys(pkg.devDependencies).sort()).toEqual(['typescript', 'vite', 'vite-plugin-singlefile', 'vitest']);
  });
});
