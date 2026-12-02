import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import type { Bridge } from './bridge/client';
import { WebViewBridge } from './bridge/client';

/**
 * 选择桥接层：
 * - 在 Shell 的 WebView2 里：`window.chrome.webview` 存在 → 真实桥接。
 * - `npm run dev`：没有 WebView2 → 模拟桥接（动态导入；正式产物里这个条件恒为 false，这段代码和模拟数据都会被删掉）。
 * - `npm run build:demo`：给审阅用的演示产物（输出到 `dist-demo`，带模拟桥接，套用和正式产物相同的严格 CSP）。不交给 Shell。
 * - 产物在普通浏览器里打开：不连任何东西，只显示「请从闲思托盘打开」。
 */
async function pickBridge(): Promise<Bridge | null> {
  const wv = window.chrome?.webview;
  if (wv) return new WebViewBridge(wv);
  if (import.meta.env.DEV || import.meta.env.VITE_XIANSI_DEMO === '1') {
    const { MockBridge } = await import('./bridge/mock');
    const { isScenarioName } = await import('./bridge/scenarios');
    const q = new URLSearchParams(window.location.search).get('scenario');
    return new MockBridge({ scenario: isScenarioName(q) ? q : 'sleeping', latencyMs: 150 });
  }
  return null;
}

void pickBridge().then((bridge) => {
  const el = document.getElementById('root');
  if (!el) return;
  createRoot(el).render(
    <StrictMode>
      <App bridge={bridge} />
    </StrictMode>,
  );
});
