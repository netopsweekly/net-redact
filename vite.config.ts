import { createHash } from 'node:crypto';
import { defineConfig, type Plugin } from 'vite';
import { viteSingleFile } from 'vite-plugin-singlefile';

/**
 * singlefile 內嵌完成後，為 index.html 內所有行內 <script>/<style>
 * 計算 SHA-256 並寫入嚴格 CSP（不使用 'unsafe-inline'）。
 */
function strictCsp(): Plugin {
  return {
    name: 'net-redact-strict-csp',
    enforce: 'post',
    generateBundle: { order: 'post', handler(_opts, bundle) {
      const html = bundle['index.html'];
      if (!html || html.type !== 'asset') return;
      let src = String(html.source);
      // U+0000 經 HTML 解析會被改寫為 U+FFFD，導致 CSP sha256 不符、整段 inline script 被瀏覽器封鎖。
      if (src.includes('\u0000')) {
        this.error('產物 HTML 含 U+0000（NUL）字元，會使 CSP sha256 與瀏覽器解析後內容不符；請移除原始碼中的 \\u0000 / \\0。');
      }
      const hashes = (tag: 'script' | 'style') => {
        const out: string[] = [];
        const re = new RegExp(`<${tag}\\b[^>]*>([\\s\\S]*?)</${tag}>`, 'g');
        for (const m of src.matchAll(re)) {
          if (m[1].length === 0) continue;
          out.push(`'sha256-${createHash('sha256').update(m[1], 'utf8').digest('base64')}'`);
        }
        return out;
      };
      const scriptSrc = hashes('script');
      const styleSrc = hashes('style');
      const csp = [
        "default-src 'none'",
        `script-src ${scriptSrc.join(' ') || "'none'"}`,
        `style-src ${styleSrc.join(' ') || "'none'"}`,
        "connect-src 'none'",
        "img-src 'none'",
        "font-src 'none'",
        "media-src 'none'",
        "object-src 'none'",
        "frame-src 'none'",
        "worker-src 'none'",
        "form-action 'none'",
        "base-uri 'none'",
      ].join('; ');
      const meta = `<meta http-equiv="Content-Security-Policy" content="${csp}">`;
      src = src.replace(/<meta http-equiv="Content-Security-Policy"[^>]*>/i, '');
      src = src.replace(/<head>/i, `<head>\n    ${meta}`);
      html.source = src;
    } },
  };
}

export default defineConfig({
  base: './',
  plugins: [viteSingleFile(), strictCsp()],
  build: {
    target: 'es2022',
    cssCodeSplit: false,
    assetsInlineLimit: 100_000_000,
    modulePreload: false,
    chunkSizeWarningLimit: 4000,
  },
});
