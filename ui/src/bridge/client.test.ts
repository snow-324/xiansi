import { describe, expect, it, vi } from 'vitest';
import { BridgeError, WebViewBridge, type WebViewLike } from './client';
import { CONTRACT_VERSION, METHOD_NAMES } from './contract';

function fakeWebView() {
  const listeners = new Set<(e: { data: unknown }) => void>();
  const posted: unknown[] = [];
  const wv: WebViewLike = {
    postMessage: (m) => posted.push(m),
    addEventListener: (_t, l) => listeners.add(l),
    removeEventListener: (_t, l) => listeners.delete(l),
  };
  const deliver = (data: unknown) => listeners.forEach((l) => l({ data }));
  return { wv, posted, deliver };
}

describe('WebView2 桥接客户端', () => {
  it('请求带 v、kind、id、method、params；按 id 配对响应', async () => {
    const { wv, posted, deliver } = fakeWebView();
    const b = new WebViewBridge(wv);
    const p = b.call('mode.set', { mode: 'full_access', hours: 2 });
    expect(posted[0]).toEqual({ v: CONTRACT_VERSION, kind: 'request', id: 1, method: 'mode.set', params: { mode: 'full_access', hours: 2 } });
    deliver({ v: 1, kind: 'response', id: 1, ok: true, result: { mode: 'FullAccess' } });
    await expect(p).resolves.toEqual({ mode: 'FullAccess' });
  });

  it('错误响应变成 BridgeError，保留 Guard 的代码', async () => {
    const { wv, deliver } = fakeWebView();
    const b = new WebViewBridge(wv);
    const p = b.call('cards.confirm_permanent', { card_id: 'D-1', nonce: 'x' });
    deliver({ v: 1, kind: 'response', id: 1, ok: false, error: { code: 'bad_confirmation_nonce' } });
    await expect(p).rejects.toMatchObject({ name: 'BridgeError', code: 'bad_confirmation_nonce' });
  });

  it('丢弃格式不对的消息：版本不对、id 不认识、事件名不认识', async () => {
    const { wv, deliver } = fakeWebView();
    const b = new WebViewBridge(wv, 50);
    const handler = vi.fn();
    b.on('notice', handler);
    const p = b.call('overview.get', {});
    deliver({ v: 2, kind: 'response', id: 1, ok: true, result: 'wrong version' });
    deliver({ v: 1, kind: 'response', id: 99, ok: true, result: 'unknown id' });
    deliver({ v: 1, kind: 'event', event: 'evil.event', data: {} });
    deliver('not json');
    deliver({ v: 1, kind: 'event', event: 'notice', data: { text: 'hi', level: 'info' } });
    expect(handler).toHaveBeenCalledTimes(1);
    await expect(p).rejects.toBeInstanceOf(BridgeError); // 超时
  });

  it('JSON 字符串形式的消息也能收', async () => {
    const { wv, deliver } = fakeWebView();
    const b = new WebViewBridge(wv);
    const p = b.call('mode.get', {});
    deliver(JSON.stringify({ v: 1, kind: 'response', id: 1, ok: true, result: { mode: 'Sandbox' } }));
    await expect(p).resolves.toEqual({ mode: 'Sandbox' });
  });

  it('方法表里没有重复，也没有能拿到 Key 的方法', () => {
    expect(new Set(METHOD_NAMES).size).toBe(METHOD_NAMES.length);
    expect(METHOD_NAMES.filter((m) => /key|secret|token/i.test(m))).toEqual([]);
  });
});
