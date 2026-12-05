import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { BreakerStatus } from '../bridge/contract';
import { formatTime } from '../format';
import { callsOf, mock, renderWith } from '../test/helpers';
import { OverviewPage } from './OverviewPage';

function show(breakers: BreakerStatus[]) {
  const b = mock();
  b.data.overview.breakers = breakers;
  const r = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
  return { ...r, b };
}

describe('总览页的熔断列表（Guard `status.breakers`）', () => {
  it('每个熔断显示名字、时间、原因（字段名是 reason），并能复位', async () => {
    const b = mock({ scenario: 'breaker' });
    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    const br = b.data.overview.breakers[0]!;
    const kv = screen.getByTestId('breaker-delete_flood');
    expect(screen.getByText(/熔断：删除申请过多/)).toBeInTheDocument();
    expect(within(kv).getByTestId('breaker-name')).toHaveTextContent('delete_flood');
    expect(within(kv).getByTestId('breaker-time')).toHaveTextContent(formatTime(br.tripped_at));
    expect(within(kv).getByTestId('breaker-reason')).toHaveTextContent('201 delete requests within 1h');
    await userEvent.click(screen.getByRole('button', { name: '复位' }));
    expect(callsOf(b, 'breakers.reset')).toEqual([{ name: 'delete_flood' }]);
  });

  it('多个熔断各占一条；Guard 没给时间或原因时写明没有给出', () => {
    show([
      { name: 'delete_flood', tripped_at: '2026-12-02T10:00:00.0000000Z', reason: '3 delete requests within 1h' },
      { name: 'repeated_error', tripped_at: null, reason: null },
    ]);
    expect(within(screen.getByTestId('breaker-delete_flood')).getByTestId('breaker-reason')).toHaveTextContent('3 delete requests within 1h');
    const second = screen.getByTestId('breaker-repeated_error');
    expect(within(second).getByTestId('breaker-time')).toHaveTextContent('Guard 没有给出');
    expect(within(second).getByTestId('breaker-reason')).toHaveTextContent('Guard 没有给出');
    expect(screen.getAllByRole('button', { name: '复位' })).toHaveLength(2);
  });

  it('读的是 reason，不是旧的 detail', () => {
    show([{ name: 'delete_flood', tripped_at: null, detail: '旧字段里的文字' } as unknown as BreakerStatus]);
    expect(screen.queryByText(/旧字段里的文字/)).toBeNull();
    expect(within(screen.getByTestId('breaker-delete_flood')).getByTestId('breaker-reason')).toHaveTextContent('Guard 没有给出');
  });
});

describe('熔断原因是不可信文字：纯文本 + 危险字符标记', () => {
  const evilReason =
    'bad\u202Etool\u2066<img src=x onerror="window.__pwned_breaker=1"><script>window.__pwned_breaker2=1</script>|unknown_tool';

  it('原文里的双向控制符被标出来，不会真的改变显示顺序', () => {
    const { container } = show([{ name: 'repeated_error', tripped_at: '2026-12-02T10:05:00.0000000Z', reason: evilReason }]);
    const reason = within(screen.getByTestId('breaker-repeated_error')).getByTestId('breaker-reason');
    expect(reason.textContent).not.toContain('\u202E');
    expect(reason.textContent).not.toContain('\u2066');
    expect(reason).toHaveTextContent('bad⟦U+202E⟧tool⟦U+2066⟧');
    expect(reason.querySelectorAll('[data-marker="bidi"]')).toHaveLength(2);
    expect(reason.tagName).toBe('BDI');
    const warnings = screen.getAllByTestId('text-warning').map((w) => w.textContent ?? '');
    expect(warnings.join()).toContain('双向控制符');
    expect(container.querySelectorAll('[data-marker="bidi"]').length).toBeGreaterThanOrEqual(2);
  });

  it('HTML 不会被执行：不生成 <img>、<script>，原样当字符显示', () => {
    const { container } = show([{ name: 'repeated_error', tripped_at: '2026-12-02T10:05:00.0000000Z', reason: evilReason }]);
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('script')).toBeNull();
    const reason = within(screen.getByTestId('breaker-repeated_error')).getByTestId('breaker-reason');
    expect(reason).toHaveTextContent('<img src=x onerror="window.__pwned_breaker=1"><script>window.__pwned_breaker2=1</script>|unknown_tool');
    const w = window as unknown as { __pwned_breaker?: number; __pwned_breaker2?: number };
    expect(w.__pwned_breaker).toBeUndefined();
    expect(w.__pwned_breaker2).toBeUndefined();
  });

  it('Guard 已经转义过的 ⟦U+202E⟧ 同样按标记显示（场景 breaker_untrusted）', () => {
    const b = mock({ scenario: 'breaker_untrusted' });
    const { container } = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    const reason = within(screen.getByTestId('breaker-repeated_error')).getByTestId('breaker-reason');
    expect(reason.querySelector('[data-marker="bidi"]')).toHaveTextContent('⟦U+202E⟧');
    expect(container.querySelector('img')).toBeNull();
    expect(reason).toHaveTextContent('<img src=x onerror="window.__pwned_breaker=1">');
    expect(screen.getAllByTestId('text-warning').map((x) => x.textContent ?? '').join()).toContain('双向控制符');
  });
});

describe('总览页顶部「对话与回复」区', () => {
  it('优先展示 phase === reply 的回复正文并跳过尾部 SLEEP 与 llm_tool_loop，严格走 UntrustedText', async () => {
    const b = mock();
    b.data.cycles = [
      {
        cycle_id: 'C-CHAT-1',
        wake_source: 'user_command',
        wake_detail: '帮我看一下今日计划 <b>重要</b>',
        started_at: '2026-12-03T12:00:00Z',
        ended_at: '2026-12-03T12:00:03Z',
        status: 'completed',
        cost_cny: 0.008,
        tool_calls: 0,
        alarm_set: null,
        steps: [
          { at: '2026-12-03T12:00:00Z', phase: 'wake', summary: '收到指令' },
          { at: '2026-12-03T12:00:02Z', phase: 'reply', summary: 'llm_tool_loop\n今日有三项待办，已完成两项。<img src=x onerror="window.__xss_reply=1">\u202E\nSLEEP' },
          { at: '2026-12-03T12:00:03Z', phase: 'commit', summary: 'llm_tool_loop' },
          { at: '2026-12-03T12:00:03Z', phase: 'sleep', summary: 'SLEEP' },
        ],
      },
    ];
    const { container } = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    const reply = await screen.findByTestId('conversation-reply-C-CHAT-1');
    expect(reply).toHaveTextContent('今日有三项待办，已完成两项。');
    expect(reply).toHaveTextContent('<img src=x onerror="window.__xss_reply=1">⟦U+202E⟧');
    expect(reply).not.toHaveTextContent('SLEEP');
    expect(reply).not.toHaveTextContent('llm_tool_loop');
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('b')).toBeNull();
  });

  it('发送消息后展示发送/思考反馈占位气泡', async () => {
    const b = mock();
    renderWith(
      <OverviewPage
        overview={b.data.overview}
        onOpen={() => undefined}
        pendingCommand={{ text: '帮我查一下磁盘空间', sentAt: '2026-12-03T12:10:00Z', phase: 'thinking', commandId: 'CMD-1' }}
      />,
      b,
    );
    const pending = await screen.findByTestId('conversation-pending');
    expect(pending).toHaveTextContent('帮我查一下磁盘空间');
    expect(pending).toHaveTextContent('正在思考并整理回复');
  });

  it('闹钟直接写进动态末尾，其它控制收纳进底部 Codex 风格按钮条，且不展示安全与见证区', async () => {
    const b = mock();
    let opened: string | null = null;
    renderWith(<OverviewPage overview={b.data.overview} onOpen={(p) => { opened = p; }} />, b);

    const feed = await screen.findByTestId('conversation-feed');
    const alarm = within(feed).getByTestId('alarm-section');
    expect(alarm).toHaveTextContent('留好闹钟，准备休息');
    expect(screen.queryByTestId('security-witness-section')).toBeNull();

    // 底部按钮条默认收起详情浮层，点击后按需弹出
    expect(screen.queryByTestId('spend-section')).toBeNull();
    expect(screen.queryByTestId('permission-section')).toBeNull();
    expect(screen.queryByTestId('vd-inline-popover')).toBeNull();

    await userEvent.click(screen.getByTestId('codex-spend-btn'));
    expect(screen.getByTestId('spend-section')).toBeInTheDocument();

    await userEvent.click(screen.getByTestId('codex-permission-btn'));
    expect(screen.queryByTestId('spend-section')).toBeNull();
    expect(screen.getByTestId('permission-section')).toBeInTheDocument();

    await userEvent.click(screen.getByTestId('codex-vd-btn'));
    expect(screen.queryByTestId('permission-section')).toBeNull();
    expect(await screen.findByTestId('vd-inline-popover')).toBeInTheDocument();
    expect(opened).toBeNull();

    await userEvent.keyboard('{Escape}');
    expect(screen.queryByTestId('vd-inline-popover')).toBeNull();
  });

  it('每条动态内可折叠展开完整思考步骤与工具调用，并对不可信内容做 UntrustedText 隔离', async () => {
    const b = mock();
    const { container } = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);

    const toggle = await screen.findByTestId('thinking-toggle-C-0105');
    expect(screen.queryByTestId('thinking-panel-C-0105')).toBeNull();

    await userEvent.click(toggle);
    const panel = screen.getByTestId('thinking-panel-C-0105');
    expect(panel).toHaveTextContent('闹钟唤醒');
    expect(panel).toHaveTextContent('列出下载目录');
    expect(panel).toHaveTextContent('D-4W8T');
    expect(container.querySelector('script')).toBeNull();

    await userEvent.click(toggle);
    expect(screen.queryByTestId('thinking-panel-C-0105')).toBeNull();
  });
});


