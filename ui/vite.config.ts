/// <reference types="vitest/config" />
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';

/**
 * 开发服务器专用：把 index.html 里的严格 CSP 换成开发版。
 * 原因：React Fast Refresh 需要一段内联脚本，HMR 需要连回开发服务器的 WebSocket。
 * 只在 `vite`（serve）时生效；`vite build` 的产物保留 index.html 里的严格 CSP 原样。
 */
function devCsp(): Plugin {
  const dev =
    "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; " +
    "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'none'; form-action 'none'";
  return {
    name: 'xiansi-dev-csp',
    apply: 'serve',
    transformIndexHtml(html) {
      return html.replace(/(http-equiv="Content-Security-Policy"\s+content=")[^"]*(")/, `$1${dev}$2`);
    },
  };
}

export default defineConfig({
  // 产物用相对路径：Shell 用 WebView2 的虚拟主机映射加载 ui/dist，不依赖具体路径
  base: './',
  plugins: [react(), devCsp()],
  server: {
    host: '0.0.0.0',
    port: 3000,
    strictPort: true,
    allowedHosts: true,
    hmr: process.env.DISABLE_HMR !== 'true',
  },
  preview: {
    host: '0.0.0.0',
    port: 3000,
    strictPort: true,
    allowedHosts: true,
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
    // 模块预加载的 polyfill 不需要（WebView2 是 Chromium），也免得多出内联脚本
    modulePreload: { polyfill: false },
    chunkSizeWarningLimit: 2048,
  },
  test: {
    environment: 'jsdom',
    globals: false,
    setupFiles: ['./src/test/setup.ts'],
    include: ['src/**/*.test.{ts,tsx}'],
    css: false,
    testTimeout: 20_000,
  },
});
