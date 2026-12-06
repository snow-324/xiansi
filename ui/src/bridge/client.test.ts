import { readFileSync } from 'node:fs';
import { describe, expect, it, vi } from 'vitest';
import { BridgeError, WebViewBridge, type WebViewLike } from './client';
import { CONTRACT_VERSION, METHOD_COUNT, METHOD_NAMES, METHOD_TABLE_COMPLETE } from './contract';
import { MockBridge } from './mock';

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

  it('方法表里没有重复，也没有能读取已有 Key/Token 的方法（仅允许一次性生成 qq.channel.generate_token）', () => {
    expect(new Set(METHOD_NAMES).size).toBe(METHOD_NAMES.length);
    expect(METHOD_NAMES.filter((m) => /key|secret|token/i.test(m))).toEqual(['qq.channel.generate_token']);
  });
});

describe('方法表（M4 收尾「对接契约」第 1 条）', () => {
  it('一共 84 个方法；包含 models.balance、translate.text 与 M9 B 站/QQ/记忆升格方法；没有 models.set_reviewer；审查模型走 reviewer.get / reviewer.set', () => {
    expect(METHOD_COUNT).toBe(84);
    expect(METHOD_NAMES).toHaveLength(METHOD_COUNT);
    expect(METHOD_TABLE_COMPLETE).toBe(true);
    expect(METHOD_NAMES).toContain('models.fetch');
    expect(METHOD_NAMES).toContain('models.balance');
    expect(METHOD_NAMES).toContain('translate.text');
    for (const m of [
      'bili.status',
      'bili.login.start',
      'bili.video.publish',
      'qq.channel.status',
      'qq.channel.config_get',
      'qq.channel.config_set',
      'qq.channel.generate_token',
      'qq.channel.connect',
      'qq.channel.disconnect',
      'qq.channel.reset_circuit',
      'qq.channel.friend_request_decide',
      'memory.staged.list',
      'memory.staged.approve',
      'memory.staged.reject',
      'persona.public.get',
      'persona.public.set',
    ] as const) {
      expect(METHOD_NAMES).toContain(m);
    }
    expect(METHOD_NAMES as readonly string[]).not.toContain('models.set_reviewer');
    expect(METHOD_NAMES.filter((m) => /set_reviewer/.test(m))).toEqual([]);
    expect(METHOD_NAMES).toContain('reviewer.get');
    expect(METHOD_NAMES).toContain('reviewer.set');
  });

  it('模拟桥接支持 models.fetch 且不回显 api_key，不认识 models.set_reviewer', async () => {
    const b = new MockBridge();
    const fetched = await b.call('models.fetch', {
      protocol: 'openai_compatible',
      base_url: 'https://api.deepseek.com/v1',
      api_key: 'sk-never-store-this',
      tier: 'triage',
      use_system_proxy: false,
    });
    expect(fetched.ok).toBe(true);
    expect(fetched.models.length).toBeGreaterThan(0);
    expect(JSON.stringify(fetched)).not.toContain('sk-never-store-this');
    expect(JSON.stringify(b.data.models)).not.toContain('sk-never-store-this');
    await expect(b.call('models.set_reviewer' as never, { reviewer: 'triage' } as never)).rejects.toMatchObject({ code: 'unknown_method' });
  });

  it('README 的方法映射和方法表一致：每个方法都有一行，models.set_reviewer 不再有映射行', () => {
    const readme = readFileSync(`${process.cwd()}/src/bridge/README.md`, 'utf8');
    const start = readme.indexOf('## 3. 方法映射');
    const end = readme.indexOf('### 3.4');
    expect(start).toBeGreaterThanOrEqual(0);
    expect(end).toBeGreaterThan(start);
    const rows = [...readme.slice(start, end).matchAll(/^\| `([a-z_]+(?:\.[a-z_]+)+)` \|/gm)].map((m) => m[1]);
    for (const m of METHOD_NAMES) expect(rows, m).toContain(m);
    expect(rows).not.toContain('models.set_reviewer');
    expect(new Set(rows).size).toBe(METHOD_COUNT);
  });
});
