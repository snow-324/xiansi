import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { BreakerStatus, CycleStreamEvent } from '../bridge/contract';
import { formatTime } from '../format';
import { callsOf, mock, renderWith } from '../test/helpers';
import { OverviewPage } from './OverviewPage';

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function emitJournalAppended(b: ReturnType<typeof mock>, cycleId: string) {
  (b as unknown as { emit: (event: 'journal.appended', data: { cycle_id: string }) => void }).emit('journal.appended', {
    cycle_id: cycleId,
  });
}

function emitCycleStream(b: ReturnType<typeof mock>, ev: CycleStreamEvent) {
  (b as unknown as { emit: (event: 'cycle.stream', data: CycleStreamEvent) => void }).emit('cycle.stream', ev);
}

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

  it('每条动态内始终可见 P2 交错过程流与合并工具调用，按需展开单条详情并对不可信内容做 UntrustedText 隔离', async () => {
    const b = mock();
    const { container } = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);

    const panel = await screen.findByTestId('thinking-panel-C-0105');
    expect(screen.getByTestId('process-summary-C-0105')).toBeInTheDocument();

    // 严格「上过程、下回复」：过程区 DOM 永远位于回复正文之前
    const processSection = screen.getByTestId('process-section-C-0105');
    const replySection = screen.getByTestId('conversation-reply-C-0105');
    expect(processSection.compareDocumentPosition(replySection) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    expect(panel).toHaveTextContent('申请删除');
    // 点开合并的工具组 -> 再点单条工具才看完整参数与卡片号
    const groupToggle = within(panel).getByRole('button', { name: /列出|申请删除/ });
    await userEvent.click(groupToggle);
    const toolList = panel.querySelector('ul');
    expect(toolList).not.toBeNull();
    const deleteRow = within(toolList!).getByRole('button', { name: /申请删除/ });
    await userEvent.click(deleteRow);
    expect(panel).toHaveTextContent('D-4W8T');
    expect(container.querySelector('script')).toBeNull();

    // 再次点击合并工具组可收起工具列表
    await userEvent.click(groupToggle);
    expect(panel.querySelector('ul')).toBeNull();
  });

  it('回归-1：初次加载动态、切回总览页以及新消息到达时自动滚动到动态流最底部', async () => {
    const scrollSpy = vi.fn();
    Object.defineProperty(HTMLElement.prototype, 'scrollIntoView', {
      configurable: true,
      writable: true,
      value: scrollSpy,
    });

    const b = mock();
    const { unmount } = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    await screen.findByTestId('conversation-feed');

    await waitFor(() => {
      expect(scrollSpy).toHaveBeenCalledWith({ behavior: 'auto', block: 'end' });
    });

    // 新消息通过 journal.appended 到达时自动平滑跟随到底部
    scrollSpy.mockClear();
    b.data.cycles.unshift({
      cycle_id: 'C-NEW-1',
      wake_source: 'user_command',
      wake_detail: '最新一条测试消息',
      started_at: '2026-12-03T12:20:00Z',
      ended_at: '2026-12-03T12:20:02Z',
      status: 'completed',
      cost_cny: 0.002,
      tool_calls: 0,
      alarm_set: null,
      steps: [{ at: '2026-12-03T12:20:02Z', phase: 'reply', summary: '收到最新消息。' }],
    });
    act(() => {
      emitJournalAppended(b, 'C-NEW-1');
    });

    await screen.findByTestId('conversation-reply-C-NEW-1');
    await waitFor(() => {
      expect(scrollSpy).toHaveBeenCalledWith({ behavior: 'smooth', block: 'end' });
    });

    // 切走再切回总览页（重新挂载）时再次自动定位到底部
    unmount();
    scrollSpy.mockClear();
    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    await screen.findByTestId('conversation-feed');
    await waitFor(() => {
      expect(scrollSpy).toHaveBeenCalledWith({ behavior: 'auto', block: 'end' });
    });
  });

  it('回归-2：等待回复或存在 running 周期时每 1.5 秒轮询 journal.list 并实时展示最新阶段/工具', async () => {
    vi.useFakeTimers();
    const b = mock();
    b.data.cycles = [
      {
        cycle_id: 'CYC-RUN-1',
        wake_source: 'user_command',
        wake_detail: '帮我检查一下磁盘',
        started_at: '2026-12-03T12:10:01Z',
        ended_at: null,
        status: 'running',
        cost_cny: 0,
        tool_calls: 0,
        alarm_set: null,
        steps: [
          { at: '2026-12-03T12:10:01Z', phase: 'snapshot', summary: 'game=False; pending_alarms=0; command_id=CMD-RUN-1' },
        ],
      },
    ];

    renderWith(
      <OverviewPage
        overview={b.data.overview}
        onOpen={() => undefined}
        pendingCommand={{ text: '帮我检查一下磁盘', sentAt: '2026-12-03T12:10:00Z', phase: 'thinking', commandId: 'CMD-RUN-1' }}
      />,
      b,
    );

    // 首次加载即展示 snapshot 实时阶段文案，而不是干等
    await act(async () => {
      await Promise.resolve();
      await Promise.resolve();
    });
    expect(screen.getByTestId('conversation-pending-status')).toHaveTextContent('正在检查 Guard 状态…');
    const callsBeforePoll = callsOf(b, 'journal.list').length;

    // 后端推进到工具调用阶段，1.5 秒轮询自动拉取并刷新实时进度
    b.data.cycles[0]!.steps.push({
      at: '2026-12-03T12:10:02Z',
      phase: 'act',
      summary: '列出目录',
      tool_call: { tool: 'list_dir', args_summary: 'D:\\', ok: true, result_code: 'ok' },
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1500);
    });
    expect(callsOf(b, 'journal.list').length).toBeGreaterThan(callsBeforePoll);
    expect(screen.getByTestId('conversation-pending-status')).toHaveTextContent('正在执行：列出目录…');

    // 再推进到定闹钟阶段
    b.data.cycles[0]!.steps.push({
      at: '2026-12-03T12:10:03Z',
      phase: 'set_alarm',
      summary: 'alarm #2 due 2026-12-03T13:00:00Z',
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(1500);
    });
    expect(screen.getByTestId('conversation-pending-status')).toHaveTextContent('正在定闹钟…');
  });

  it('回归-3：旧周期不误显 episode_saved/SLEEP；指令周期完成后立刻清除思考占位并展示完整 reply 正文', async () => {
    const b = mock();
    b.data.cycles = [
      {
        cycle_id: 'C-OLD-NO-REPLY',
        wake_source: 'user_command',
        wake_detail: '历史旧问题',
        started_at: '2026-12-03T11:00:00Z',
        ended_at: '2026-12-03T11:00:04Z',
        status: 'completed',
        cost_cny: 0.003,
        tool_calls: 0,
        alarm_set: null,
        steps: [
          { at: '2026-12-03T11:00:01Z', phase: 'reflect', summary: 'tainted=False fallback=False limit=-' },
          { at: '2026-12-03T11:00:02Z', phase: 'commit', summary: 'episode_saved tainted=False no_dream' },
          { at: '2026-12-03T11:00:03Z', phase: 'sleep', summary: 'SLEEP' },
        ],
      },
    ];

    const resolvedIds: string[] = [];
    const { container } = renderWith(
      <OverviewPage
        overview={b.data.overview}
        onOpen={() => undefined}
        pendingCommand={{ text: '帮我看下 D 盘', sentAt: '2026-12-03T12:30:00Z', phase: 'thinking', commandId: 'CMD-FIN-1' }}
        onPendingResolved={(id) => resolvedIds.push(id)}
      />,
      b,
    );

    // 历史旧周期无 reply 阶段，绝不误显 episode_saved / tainted= / SLEEP
    const oldReply = await screen.findByTestId('conversation-reply-C-OLD-NO-REPLY');
    expect(oldReply).toHaveTextContent('本次周期未产生文本回复。');
    expect(oldReply).not.toHaveTextContent('episode_saved');
    expect(oldReply).not.toHaveTextContent('tainted=');
    expect(oldReply).not.toHaveTextContent('SLEEP');

    // 此时新指令尚未落盘，展示思考占位卡片
    expect(screen.getByTestId('conversation-pending')).toHaveTextContent('已收到指令，闲思正在思考并整理回复…');

    // 指令周期完成（cycle_id 与 command_id 不同，通过 snapshot 中的 command_id= 关联）
    b.data.cycles.unshift({
      cycle_id: 'CYC-FIN-99',
      wake_source: 'user_command',
      wake_detail: '帮我看下 D 盘',
      started_at: '2026-12-03T12:30:01Z',
      ended_at: '2026-12-03T12:30:05Z',
      status: 'completed',
      cost_cny: 0.005,
      tool_calls: 1,
      alarm_set: null,
      steps: [
        { at: '2026-12-03T12:30:01Z', phase: 'snapshot', summary: 'game=False; pending_alarms=0; command_id=CMD-FIN-1' },
        { at: '2026-12-03T12:30:04Z', phase: 'reply', summary: 'D 盘目前剩余 128 GB。<script>window.__xss=1</script>\nSLEEP' },
        { at: '2026-12-03T12:30:05Z', phase: 'commit', summary: 'episode_saved tainted=False no_dream' },
      ],
    });

    act(() => {
      emitJournalAppended(b, 'CYC-FIN-99');
    });

    // 完成后立刻清除占位卡片并展示完整 reply 正文（全程 UntrustedText，不执行脚本）
    const newReply = await screen.findByTestId('conversation-reply-CYC-FIN-99');
    expect(newReply).toHaveTextContent('D 盘目前剩余 128 GB。<script>window.__xss=1</script>');
    expect(newReply).not.toHaveTextContent('episode_saved');
    expect(newReply).not.toHaveTextContent('SLEEP');
    expect(screen.queryByTestId('conversation-pending')).toBeNull();
    expect(resolvedIds).toContain('CMD-FIN-1');
    expect(container.querySelector('script')).toBeNull();
  });

  it('replyText 使用 SafeMarkdown 渲染常见语法并防御 HTML/危险链接/自动外图', async () => {
    const b = mock();
    b.data.overview.next_alarm = null;
    b.data.cycles = [
      {
        cycle_id: 'CYC-MD-1',
        wake_source: 'user_command',
        wake_detail: '汇报检查结果',
        started_at: '2026-12-06T03:00:00Z',
        ended_at: '2026-12-06T03:00:08Z',
        status: 'completed',
        cost_cny: 0.002,
        tool_calls: 0,
        alarm_set: null,
        steps: [
          {
            at: '2026-12-06T03:00:07Z',
            phase: 'reply',
            summary: [
              '## **巡检摘要**',
              '',
              '- 目录 `D:/logs` 清理完毕',
              '- [危险链接](javascript:alert(1)) 与 [安全参考](https://example.com/ok)',
              '',
              '| 项目 | 状态 |',
              '| --- | --- |',
              '| 磁盘 | 正常 |',
              '',
              '![外链图](https://evil.invalid/pixel.png) <b>字面HTML</b>',
            ].join('\n'),
          },
        ],
      },
    ];

    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    const reply = await screen.findByTestId('conversation-reply-CYC-MD-1');

    expect(reply.querySelector('h2')).toHaveTextContent('巡检摘要');
    expect(reply.querySelector('h2 strong')).toHaveTextContent('巡检摘要');
    expect(reply.querySelector('ul code')).toHaveTextContent('D:/logs');
    expect(reply.querySelector('table')).not.toBeNull();
    expect(reply.querySelector('td')).toHaveTextContent('磁盘');

    const links = reply.querySelectorAll('a');
    expect(links.length).toBe(1);
    expect(links[0]?.getAttribute('href')).toBe('https://example.com/ok');
    expect(reply.querySelector('[data-blocked-link="true"]')).toHaveTextContent('危险链接');
    expect(reply.querySelector('[data-blocked-image="true"]')).toHaveTextContent('外链图');

    // 不生成 <img> 与 <b>，原始 HTML 保留字面纯文本
    expect(reply.querySelector('img')).toBeNull();
    expect(reply.querySelector('b')).toBeNull();
    expect(reply).toHaveTextContent('<b>字面HTML</b>');
  });

  it('P2：running 与完成后均保持交错过程流可见（不再外层总折叠吞掉），思考块默认折叠且不重复进最终回复', async () => {
    const b = mock();
    b.data.overview.next_alarm = null;
    b.data.cycles = [
      {
        cycle_id: 'CYC-LIVE-1',
        wake_source: 'user_command',
        wake_detail: '查一下桌面大文件',
        started_at: '2026-12-06T03:10:00Z',
        ended_at: null,
        status: 'running',
        cost_cny: 0.001,
        tool_calls: 1,
        alarm_set: null,
        steps: [
          { at: '2026-12-06T03:10:01Z', phase: 'wake', summary: 'source=Boot mode=FullAutonomous' },
          { at: '2026-12-06T03:10:01Z', phase: 'snapshot', summary: 'game=False; pending_alarms=1; command_id=CMD-LIVE-1' },
          { at: '2026-12-06T03:10:01Z', phase: 'recall', summary: 'recalled=5 active_projects=1' },
          { at: '2026-12-06T03:10:01Z', phase: 'decide', summary: 'mode=llm' },
          { at: '2026-12-06T03:10:01Z', phase: 'act', summary: 'llm_tool_loop' },
          { at: '2026-12-06T03:10:02Z', phase: 'decide', step_kind: 'thought', summary: '先列目录看看 `index.html` 与占用。\n第二行说明。' },
          {
            at: '2026-12-06T03:10:03Z',
            phase: 'act',
            summary: 'list_dir ok',
            tool_call: {
              tool: 'list_dir',
              ok: true,
              result_code: 'Ok',
              args_summary: 'path="D:/temp"',
              result_summary: '12 items',
            },
          },
        ],
      },
    ];

    renderWith(
      <OverviewPage
        overview={b.data.overview}
        onOpen={() => undefined}
        pendingCommand={{ text: '查一下桌面大文件', sentAt: '2026-12-06T03:09:59Z', phase: 'thinking', commandId: 'CMD-LIVE-1' }}
      />,
      b,
    );

    // 运行中直接原地展示 P2 过程面板，中间短句经 SafeMarkdown 渲染行内代码且无黄色 ↵ / ⚠️ 含换行
    const panel = await screen.findByTestId('thinking-panel-CYC-LIVE-1');
    expect(panel).toHaveTextContent('先列目录看看');
    expect(panel.querySelector('code')).toHaveTextContent('index.html');
    expect(panel).not.toHaveTextContent('↵');
    expect(panel).not.toHaveTextContent('含换行');
    expect(panel).toHaveTextContent('列出 temp');
    expect(panel).not.toHaveTextContent('source=Boot');
    expect(panel).not.toHaveTextContent('mode=llm');
    expect(panel).not.toHaveTextContent('llm_tool_loop');
    expect(panel).not.toHaveTextContent('recalled=5');
    expect(panel).not.toHaveTextContent('pending_alarms=1');
    expect(screen.getByTestId('conversation-pending-status')).toBeInTheDocument();
    expect(screen.queryByTestId('conversation-pending')).toBeNull();

    // 严格「上过程、下回复」
    const processSection = screen.getByTestId('process-section-CYC-LIVE-1');
    const replySection = screen.getByTestId('conversation-reply-CYC-LIVE-1');
    expect(processSection.compareDocumentPosition(replySection) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();

    // 增量追加第二步工具调用并刷新 -> 连续工具自动合并为极简人话摘要
    b.data.cycles[0]!.tool_calls = 2;
    b.data.cycles[0]!.steps.push({
      at: '2026-12-06T03:10:05Z',
      phase: 'act',
      summary: 'read_text ok',
      tool_call: {
        tool: 'read_text',
        ok: true,
        result_code: 'Ok',
        args_summary: 'path="D:/temp/report.txt"',
        result_summary: '420 bytes',
      },
    });
    act(() => {
      emitJournalAppended(b, 'CYC-LIVE-1');
    });

    await waitFor(() => {
      expect(screen.getByTestId('thinking-panel-CYC-LIVE-1')).toHaveTextContent('读取 report.txt，列出 1 个目录');
    });

    // 周期完成后不再用外层总折叠盖子吞掉中间流：工具行与中间短句保持交错可见，且不重复拼进最终回复
    b.data.cycles[0]!.status = 'completed';
    b.data.cycles[0]!.ended_at = '2026-12-06T03:10:08Z';
    b.data.cycles[0]!.steps.push({
      at: '2026-12-06T03:10:07Z',
      phase: 'reply',
      summary: '已经查完，最大的是 report.txt。',
    });
    act(() => {
      emitJournalAppended(b, 'CYC-LIVE-1');
    });

    const finalReply = await screen.findByTestId('conversation-reply-CYC-LIVE-1');
    expect(finalReply).toHaveTextContent('已经查完，最大的是 report.txt。');
    expect(finalReply).not.toHaveTextContent('先列目录看看');
    expect(screen.getByTestId('thinking-panel-CYC-LIVE-1')).toBeInTheDocument();
    expect(screen.getByTestId('thinking-panel-CYC-LIVE-1')).toHaveTextContent('读取 report.txt，列出 1 个目录');
    expect(screen.getByTestId('process-summary-CYC-LIVE-1')).toHaveTextContent('已用时 8 秒 · 思考 1 次 · 调用 2 次工具');
  });

  it('思考块无论运行中或已完成均默认全折叠，展开后零 ↵/零含换行警告，且支持英文按需翻译「查看原文/查看译文」与失败降级', async () => {
    window.localStorage.removeItem('xiansi.reasoningAutoTranslate');
    const b = mock();
    b.data.overview.next_alarm = null;
    b.translateResponder = (text) => ({
      ok: true,
      translated: '第一步：检查本地目录。\n第二步：汇总结果。',
      source_lang: 'en',
      target_lang: 'zh-CN',
      skipped: false,
      cached: false,
      redacted: false,
      fallback: false,
      message: null,
    });
    b.data.cycles = [
      {
        cycle_id: 'CYC-REASON-1',
        wake_source: 'user_command',
        wake_detail: '检查一下项目状态',
        started_at: '2026-12-06T05:00:00Z',
        ended_at: '2026-12-06T05:00:06Z',
        status: 'completed',
        cost_cny: 0.002,
        tool_calls: 0,
        alarm_set: null,
        steps: [
          {
            at: '2026-12-06T05:00:01Z',
            phase: 'decide',
            step_kind: 'reasoning',
            summary: 'Step 1: inspect local folder.\nStep 2: summarize findings.',
          },
          {
            at: '2026-12-06T05:00:05Z',
            phase: 'reply',
            summary: '检查完毕，一切正常。',
          },
        ],
      },
    ];

    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);

    const toggle = await screen.findByTestId('process-reasoning-toggle-step-r-0');
    // 默认折叠，未点击前不展示正文也不发起翻译请求
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    expect(screen.queryByTestId('process-reasoning-body-step-r-0')).toBeNull();
    expect(callsOf(b, 'translate.text')).toHaveLength(0);

    // 手动点击展开 -> 自动调用 translate.text，展示译文 + 「查看原文」按钮，且无黄色 ↵ 与 ⚠️ 含换行
    await userEvent.click(toggle);
    const body = await screen.findByTestId('process-reasoning-body-step-r-0');
    await waitFor(() => {
      expect(body).toHaveTextContent('第一步：检查本地目录。');
    });
    expect(body).not.toHaveTextContent('↵');
    expect(body).not.toHaveTextContent('含换行');
    expect(callsOf(b, 'translate.text')).toHaveLength(1);

    const langBtn = await screen.findByTestId('reasoning-translate-toggle-step-r-0');
    expect(langBtn).toHaveTextContent('查看原文');

    // 切换为原文
    await userEvent.click(langBtn);
    expect(body).toHaveTextContent('Step 1: inspect local folder.');
    expect(langBtn).toHaveTextContent('查看译文');

    // 再切回译文
    await userEvent.click(langBtn);
    expect(body).toHaveTextContent('第一步：检查本地目录。');
    expect(langBtn).toHaveTextContent('查看原文');
  });

  it('思考块翻译失败降级时直接显示原文并给弱提示，不弹红框；同时仍保留零宽字符危险转义', async () => {
    window.localStorage.removeItem('xiansi.reasoningAutoTranslate');
    const b = mock();
    b.data.overview.next_alarm = null;
    b.translateResponder = () => ({
      ok: false,
      fallback: true,
      translated: null,
      target_lang: 'zh-CN',
      message: '翻译服务暂不可用（HTTP 429）',
    });
    b.data.cycles = [
      {
        cycle_id: 'CYC-REASON-FAIL',
        wake_source: 'user_command',
        wake_detail: 'test fallback',
        started_at: '2026-12-06T05:10:00Z',
        ended_at: '2026-12-06T05:10:03Z',
        status: 'completed',
        cost_cny: 0.001,
        tool_calls: 0,
        alarm_set: null,
        steps: [
          {
            at: '2026-12-06T05:10:01Z',
            phase: 'decide',
            step_kind: 'reasoning',
            summary: 'Check hidden\u200Bchar\nnext line.',
          },
          { at: '2026-12-06T05:10:02Z', phase: 'reply', summary: 'Done.' },
        ],
      },
    ];

    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    await userEvent.click(await screen.findByTestId('process-reasoning-toggle-step-r-0'));

    const note = await screen.findByTestId('reasoning-translate-note-step-r-0');
    expect(note).toHaveTextContent('翻译服务暂不可用（HTTP 429）');
    const body = screen.getByTestId('process-reasoning-body-step-r-0');
    expect(body).toHaveTextContent('Check hidden⟦U+200B⟧char');
    expect(body).not.toHaveTextContent('↵');
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('P2 实时流式推送（cycle.stream）：穿插展示思考链、阶段短语、合并工具与最下方逐字 SafeMarkdown 回复', async () => {
    const b = mock();
    b.data.overview.next_alarm = null;
    b.data.cycles = [
      {
        cycle_id: 'CYC-STREAM-P2',
        wake_source: 'user_command',
        wake_detail: '读一下运维手册并总结',
        started_at: '2026-12-06T04:00:00Z',
        ended_at: null,
        status: 'running',
        cost_cny: 0.002,
        tool_calls: 0,
        alarm_set: null,
        steps: [],
      },
    ];

    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    await screen.findByTestId('conversation-turn-CYC-STREAM-P2');

    act(() => {
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 1, kind: 'reasoning', delta: '先规划读取手册和检查状态。', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 2, kind: 'text', delta: '我先去翻一下手册。', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 3, kind: 'tool_start', tool: 'read_text', delta: '读取 闲思运维手册.md', args_summary: 'path=D:\\Xiansi\\playground\\闲思运维手册.md', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 4, kind: 'tool_end', tool: 'read_text', delta: '读取 闲思运维手册.md', ok: true, result_code: 'ok', result_summary: '{"ok":true}', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 5, kind: 'tool_start', tool: 'list_dir', delta: '列出 playground', args_summary: 'path=D:\\Xiansi\\playground', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 6, kind: 'tool_end', tool: 'list_dir', delta: '列出 playground', ok: true, result_code: 'ok', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 7, kind: 'tool_start', tool: 'guard_status', delta: '检查安全状态', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 8, kind: 'tool_end', tool: 'guard_status', delta: '检查安全状态', ok: true, result_code: 'ok', turn: 0 });
      emitCycleStream(b, { cycle_id: 'CYC-STREAM-P2', seq: 9, kind: 'text', delta: '## 总结\n\n- 手册已读完', turn: 1 });
    });

    const panel = await screen.findByTestId('thinking-panel-CYC-STREAM-P2');
    expect(panel).toHaveTextContent('我先去翻一下手册。');
    expect(panel).toHaveTextContent('读取 闲思运维手册.md，列出 1 个目录，检查安全状态');

    const reply = screen.getByTestId('conversation-reply-CYC-STREAM-P2');
    expect(reply.querySelector('h2')).toHaveTextContent('总结');
    expect(reply).toHaveTextContent('手册已读完');

    // 上过程、下回复严格有序
    const processSection = screen.getByTestId('process-section-CYC-STREAM-P2');
    expect(processSection.compareDocumentPosition(reply) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('闹钟左侧显示真实设定时间而非未来唤醒时间，且后续回复排在上一轮闹钟之后', async () => {
    const b = mock();
    const alarmAt = '2026-12-06T04:12:00Z'; // +08:00 为 12:12
    const alarmSetAt = '2026-12-06T03:05:00Z'; // +08:00 为 11:05
    b.data.overview.next_alarm = {
      at: alarmAt,
      set_at: alarmSetAt,
      cycle_id: 'CYC-ALARM-1',
      reason: '午休后继续整理',
    };
    b.data.cycles = [
      {
        cycle_id: 'CYC-AFTER-2',
        wake_source: 'user_command',
        wake_detail: '11:33 叫你起来干活',
        started_at: '2026-12-06T03:33:00Z',
        ended_at: '2026-12-06T03:33:12Z',
        status: 'completed',
        cost_cny: 0.002,
        tool_calls: 0,
        alarm_set: null,
        steps: [{ at: '2026-12-06T03:33:10Z', phase: 'reply', summary: '收到，我现在起来继续干活！' }],
      },
      {
        cycle_id: 'CYC-ALARM-1',
        wake_source: 'alarm',
        wake_detail: null,
        started_at: '2026-12-06T03:04:00Z',
        ended_at: '2026-12-06T03:05:00Z',
        status: 'completed',
        cost_cny: 0.002,
        tool_calls: 0,
        alarm_set: {
          at: alarmAt,
          set_at: alarmSetAt,
          cycle_id: 'CYC-ALARM-1',
          reason: '午休后继续整理',
        },
        steps: [{ at: '2026-12-06T03:04:55Z', phase: 'reply', summary: '我先定个闹钟休息一会儿。' }],
      },
    ];

    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);

    const alarmSection = await screen.findByTestId('alarm-section');
    const alarmSetTime = screen.getByTestId('alarm-set-time');
    const firstTurn = screen.getByTestId('conversation-turn-CYC-ALARM-1');
    const secondTurn = screen.getByTestId('conversation-turn-CYC-AFTER-2');

    // 左侧显示真实设定时间（不是未来唤醒时间 12:12），正文明示下次醒来时间
    expect(alarmSetTime).toHaveTextContent(formatTime(alarmSetAt).slice(11));
    expect(alarmSetTime).not.toHaveTextContent(formatTime(alarmAt).slice(11));
    expect(alarmSection).toHaveTextContent(`下次醒来：${formatTime(alarmAt)}`);

    // DOM 顺序：设定闹钟周期 -> 闹钟卡片 -> 后续唤醒回复（回复在闹钟后面）
    expect(firstTurn.compareDocumentPosition(alarmSection) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(alarmSection.compareDocumentPosition(secondTurn) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });
});


