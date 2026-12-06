import { describe, expect, it } from 'vitest';
import type { Cycle } from './bridge/contract';
import {
  applyCycleStreamEvent,
  buildActivityTimeline,
  buildConversationTurns,
  buildCycleProcessItems,
  buildTimelineEntries,
  cleanReplyText,
  describeCycleProgress,
  extractCycleReply,
  extractLiveStreamingReply,
  findMatchingTurnForPending,
  formatProcessSummaryLine,
  type TimelineAlarmInfo,
} from './conversation';
import { toolLabel } from './format';

function makeCycle(partial: Partial<Cycle>): Cycle {
  return {
    cycle_id: 'C-1',
    wake_source: 'user_command',
    wake_detail: '测试问题',
    started_at: '2026-12-03T10:00:00Z',
    ended_at: '2026-12-03T10:00:02Z',
    status: 'completed',
    cost_cny: 0.001,
    tool_calls: 0,
    alarm_set: null,
    steps: [],
    ...partial,
  };
}

describe('conversation 纯函数逻辑', () => {
  it('cleanReplyText 跳过 llm_tool_loop 占位行和尾部 SLEEP 行', () => {
    expect(cleanReplyText('llm_tool_loop\n这是正经回复。\n\nSLEEP\n')).toBe('这是正经回复。');
    expect(cleanReplyText('第一段\n第二段\nsleep  ')).toBe('第一段\n第二段');
    expect(cleanReplyText('llm_tool_loop\nSLEEP')).toBe('');
    expect(cleanReplyText('  \n  ')).toBe('');
  });

  it('extractCycleReply 优先选择 phase === reply 并清洗尾部 SLEEP / llm_tool_loop', () => {
    const cycle = makeCycle({
      steps: [
        { at: '2026-12-03T10:00:00Z', phase: 'wake', summary: '收到指令' },
        { at: '2026-12-03T10:00:01Z', phase: 'reply', summary: '已帮你整理好要点。\nSLEEP' },
        { at: '2026-12-03T10:00:02Z', phase: 'commit', summary: 'llm_tool_loop' },
        { at: '2026-12-03T10:00:02Z', phase: 'sleep', summary: 'SLEEP' },
      ],
    });
    const res = extractCycleReply(cycle);
    expect(res).toEqual({
      text: '已帮你整理好要点。',
      at: '2026-12-03T10:00:01Z',
      isReplyPhase: true,
    });
  });

  it('没有 reply 阶段时跳过 llm_tool_loop 回退到有效 commit/reflect', () => {
    const cycle = makeCycle({
      steps: [
        { at: '2026-12-03T10:00:01Z', phase: 'reflect', summary: '复盘完成，未发现异常。' },
        { at: '2026-12-03T10:00:02Z', phase: 'commit', summary: 'llm_tool_loop' },
      ],
    });
    expect(extractCycleReply(cycle)).toEqual({
      text: '复盘完成，未发现异常。',
      at: '2026-12-03T10:00:01Z',
      isReplyPhase: false,
    });
  });

  it('buildConversationTurns 只纳入用户对话或含 reply 的周期，并按时间正序排列', () => {
    const cycles: Cycle[] = [
      makeCycle({
        cycle_id: 'C-3',
        started_at: '2026-12-03T10:05:00Z',
        wake_source: 'user_command',
        wake_detail: '后发的问题',
        steps: [{ at: '2026-12-03T10:05:01Z', phase: 'reply', summary: '后发的回复\nSLEEP' }],
      }),
      makeCycle({
        cycle_id: 'C-2',
        started_at: '2026-12-03T10:02:00Z',
        wake_source: 'alarm',
        wake_detail: '定时巡检',
        steps: [{ at: '2026-12-03T10:02:01Z', phase: 'sleep', summary: 'SLEEP' }],
      }),
      makeCycle({
        cycle_id: 'C-1',
        started_at: '2026-12-03T10:00:00Z',
        wake_source: 'user_command',
        wake_detail: '先发的问题',
        steps: [{ at: '2026-12-03T10:00:01Z', phase: 'reply', summary: '先发的回复' }],
      }),
    ];
    const turns = buildConversationTurns(cycles);
    expect(turns.map((t) => t.cycleId)).toEqual(['C-1', 'C-3']);
    expect(turns[0]?.replyText).toBe('先发的回复');
    expect(turns[1]?.replyText).toBe('后发的回复');
  });

  it('buildActivityTimeline 保留全部自主与指令周期及完整思考 steps', () => {
    const cycles: Cycle[] = [
      makeCycle({
        cycle_id: 'C-2',
        started_at: '2026-12-03T10:05:00Z',
        wake_source: 'alarm',
        wake_detail: '巡检下载目录',
        steps: [
          { at: '2026-12-03T10:05:00Z', phase: 'wake', summary: '闹钟唤醒' },
          { at: '2026-12-03T10:05:01Z', phase: 'reflect', summary: '两张卡片待确认' },
        ],
      }),
      makeCycle({
        cycle_id: 'C-1',
        started_at: '2026-12-03T10:00:00Z',
        wake_source: 'user_command',
        wake_detail: '查空间',
        steps: [{ at: '2026-12-03T10:00:01Z', phase: 'reply', summary: '剩 40 GB' }],
      }),
    ];
    const timeline = buildActivityTimeline(cycles);
    expect(timeline.map((t) => t.cycleId)).toEqual(['C-1', 'C-2']);
    expect(timeline[1]?.steps).toHaveLength(2);
    expect(timeline[1]?.replyText).toBe('两张卡片待确认');
  });

  it('cleanReplyText 与 extractCycleReply 严禁把 episode_saved / tainted= / SLEEP / llm_tool_loop 当回复正文', () => {
    expect(cleanReplyText('episode_saved tainted=False no_dream')).toBe('');
    expect(cleanReplyText('tainted=True fallback=False limit=-')).toBe('');
    expect(cleanReplyText('mode=llm\nllm_tool_loop\nSLEEP')).toBe('');

    const legacyCycle = makeCycle({
      cycle_id: 'C-LEGACY-1',
      steps: [
        { at: '2026-12-03T10:00:00Z', phase: 'wake', summary: 'source=UserCommand mode=FullAutonomous' },
        { at: '2026-12-03T10:00:01Z', phase: 'decide', summary: 'mode=llm' },
        { at: '2026-12-03T10:00:02Z', phase: 'act', summary: 'llm_tool_loop' },
        { at: '2026-12-03T10:00:03Z', phase: 'reflect', summary: 'tainted=False fallback=False limit=-' },
        { at: '2026-12-03T10:00:04Z', phase: 'commit', summary: 'episode_saved tainted=False no_dream' },
        { at: '2026-12-03T10:00:05Z', phase: 'sleep', summary: 'SLEEP' },
      ],
    });
    expect(extractCycleReply(legacyCycle)).toBeNull();
  });

  it('findMatchingTurnForPending 支持按 cycleId、步骤 command_id 标记与同文本时间窗匹配', () => {
    const turns = buildActivityTimeline([
      makeCycle({
        cycle_id: 'CYC-900',
        wake_source: 'user_command',
        wake_detail: '帮我查一下目录',
        started_at: '2026-12-03T10:05:01Z',
        steps: [
          { at: '2026-12-03T10:05:01Z', phase: 'snapshot', summary: 'game=False; pending_alarms=1; command_id=CMD-10' },
        ],
      }),
      makeCycle({
        cycle_id: 'CYC-899',
        wake_source: 'user_command',
        wake_detail: '先发的问题',
        started_at: '2026-12-03T10:00:01Z',
        steps: [
          { at: '2026-12-03T10:00:01Z', phase: 'snapshot', summary: 'game=False; pending_alarms=0; command_id=CMD-1' },
        ],
      }),
    ]);

    // command_id=CMD-1 不应误命中 command_id=CMD-10
    expect(
      findMatchingTurnForPending(turns, { commandId: 'CMD-1', text: '先发的问题', sentAt: '2026-12-03T10:00:00Z' })?.cycleId,
    ).toBe('CYC-899');
    expect(
      findMatchingTurnForPending(turns, { commandId: 'CMD-10', text: '帮我查一下目录', sentAt: '2026-12-03T10:05:00Z' })?.cycleId,
    ).toBe('CYC-900');
    // 无 commandId 时按同文本 + 时间窗匹配
    expect(
      findMatchingTurnForPending(turns, { commandId: null, text: '帮我查一下目录', sentAt: '2026-12-03T10:05:00Z' })?.cycleId,
    ).toBe('CYC-900');
  });

  it('describeCycleProgress 提炼当前阶段或工具调用的实时反馈文案', () => {
    expect(describeCycleProgress([], toolLabel)).toBeNull();
    expect(
      describeCycleProgress([{ at: '2026-12-03T10:00:00Z', phase: 'snapshot', summary: 'game=False' }], toolLabel),
    ).toBe('正在检查 Guard 状态…');
    expect(
      describeCycleProgress(
        [
          {
            at: '2026-12-03T10:00:01Z',
            phase: 'act',
            summary: '列出目录',
            tool_call: { tool: 'list_dir', args_summary: 'D:\\Downloads', ok: true, result_code: 'ok' },
          },
        ],
        toolLabel,
      ),
    ).toBe('正在执行：列出目录…');
    expect(
      describeCycleProgress([{ at: '2026-12-03T10:00:02Z', phase: 'set_alarm', summary: 'alarm #1' }], toolLabel),
    ).toBe('正在定闹钟…');
  });

  it('buildTimelineEntries 将闹钟归属在设定它的周期之后，后续唤醒回复一定排在闹钟之后', () => {
    const c1 = makeCycle({
      cycle_id: 'C-10',
      started_at: '2026-12-06T03:00:00Z',
      ended_at: '2026-12-06T03:01:00Z',
      steps: [{ at: '2026-12-06T03:00:50Z', phase: 'reply', summary: '我先定个闹钟休息会儿。' }],
      alarm_set: {
        at: '2026-12-06T04:12:00Z',
        set_at: '2026-12-06T03:01:00Z',
        cycle_id: 'C-10',
        reason: '午休',
      },
    });
    const c2 = makeCycle({
      cycle_id: 'C-11',
      wake_detail: '刚醒呀？',
      started_at: '2026-12-06T03:33:00Z',
      ended_at: '2026-12-06T03:33:20Z',
      steps: [{ at: '2026-12-06T03:33:18Z', phase: 'reply', summary: '我被主人提前叫醒啦！' }],
    });

    const turns = buildConversationTurns([c2, c1]);
    expect(buildTimelineEntries(turns, null).map((e) => e.kind)).toEqual(['turn', 'turn']);

    const alarm: TimelineAlarmInfo = {
      at: '2026-12-06T04:12:00Z',
      set_at: '2026-12-06T03:01:00Z',
      cycle_id: 'C-10',
      reason: '午休',
    };
    const entries = buildTimelineEntries(turns, alarm);
    expect(entries.map((e) => (e.kind === 'turn' ? e.turn.cycleId : 'ALARM'))).toEqual(['C-10', 'ALARM', 'C-11']);

    const alarmEntry = entries[1]!;
    expect(alarmEntry.kind).toBe('alarm');
    if (alarmEntry.kind === 'alarm') {
      // 左侧时间戳绝不取未来唤醒时间 at，优先取真实设定时间 set_at
      expect(alarmEntry.stampSource).toBe('2026-12-06T03:01:00Z');
      expect(alarmEntry.stampSource).not.toBe(alarm.at);
    }
  });

  it('running 周期的 decide 中间思考不会冒充最终 replyText', () => {
    const running = makeCycle({
      cycle_id: 'C-RUN-THOUGHT',
      status: 'running',
      ended_at: null,
      steps: [{ at: '2026-12-06T03:00:02Z', phase: 'decide', summary: '先列目录再检查文件。' }],
    });
    expect(extractCycleReply(running)).toBeNull();
  });

  it('buildTimelineEntries 在未命中 cycle_id 时按 set_at 排入正确位置，缺失 set_at 时才兜底末尾', () => {
    const c1 = makeCycle({
      cycle_id: 'C-20',
      started_at: '2026-12-06T02:00:00Z',
      ended_at: '2026-12-06T02:01:00Z',
      steps: [{ at: '2026-12-06T02:00:50Z', phase: 'reply', summary: '第一轮' }],
    });
    const c2 = makeCycle({
      cycle_id: 'C-21',
      started_at: '2026-12-06T03:30:00Z',
      ended_at: '2026-12-06T03:31:00Z',
      steps: [{ at: '2026-12-06T03:30:50Z', phase: 'reply', summary: '后续回复' }],
    });
    // journal.list 按新到旧返回，buildConversationTurns 会翻转为时间正序 [C-20, C-21]
    const turns = buildConversationTurns([c2, c1]);

    const midAlarm: TimelineAlarmInfo = {
      at: '2026-12-06T04:12:00Z',
      set_at: '2026-12-06T02:45:00Z',
      cycle_id: 'C-OLD-OUT-OF-WINDOW',
      reason: '中间设定的闹钟',
    };
    const midEntries = buildTimelineEntries(turns, midAlarm);
    expect(midEntries.map((e) => (e.kind === 'turn' ? e.turn.cycleId : 'ALARM'))).toEqual(['C-20', 'ALARM', 'C-21']);
    expect(midEntries[1]!.kind === 'alarm' && midEntries[1]!.stampSource).toBe('2026-12-06T02:45:00Z');

    const legacyAlarm: TimelineAlarmInfo = {
      at: '2026-12-06T04:12:00Z',
      reason: '旧数据无 set_at',
    };
    const tailEntries = buildTimelineEntries(turns, legacyAlarm);
    expect(tailEntries.map((e) => (e.kind === 'turn' ? e.turn.cycleId : 'ALARM'))).toEqual(['C-20', 'C-21', 'ALARM']);
    expect(tailEntries[2]!.kind === 'alarm' && tailEntries[2]!.stampSource).toBeNull();
  });

  it('P2：buildCycleProcessItems 过滤机器调试行并合并连续工具调用为人话摘要', () => {
    const items = buildCycleProcessItems(
      [
        { at: '2026-12-06T04:00:00Z', phase: 'wake', summary: 'source=Boot mode=FullAutonomous' },
        { at: '2026-12-06T04:00:01Z', phase: 'recall', summary: 'recalled=5 active_projects=1' },
        { at: '2026-12-06T04:00:01Z', phase: 'decide', summary: 'mode=llm' },
        { at: '2026-12-06T04:00:01Z', phase: 'act', summary: 'llm_tool_loop' },
        { at: '2026-12-06T04:00:02Z', phase: 'decide', step_kind: 'reasoning', summary: '先检查安全状态再读手册' },
        { at: '2026-12-06T04:00:03Z', phase: 'act', summary: 'read_text', tool_call: { tool: 'read_text', args_summary: 'path=D:\\Xiansi\\playground\\闲思运维手册.md', ok: true, result_code: 'ok' } },
        { at: '2026-12-06T04:00:04Z', phase: 'act', summary: 'list_dir', tool_call: { tool: 'list_dir', args_summary: 'path=D:\\Xiansi\\playground', ok: true, result_code: 'ok' } },
        { at: '2026-12-06T04:00:05Z', phase: 'act', summary: 'guard_status', tool_call: { tool: 'guard_status', args_summary: '', ok: true, result_code: 'ok' } },
        { at: '2026-12-06T04:00:06Z', phase: 'commit', summary: 'episode_saved tainted=False no_dream' },
      ],
      null,
      toolLabel,
    );

    expect(items).toHaveLength(2);
    expect(items[0]?.kind).toBe('reasoning');
    expect(items[1]?.kind).toBe('tool_group');
    if (items[1]?.kind === 'tool_group') {
      expect(items[1].tools).toHaveLength(3);
      expect(items[1].summary).toBe('读取 闲思运维手册.md，列出 1 个目录，检查安全状态');
    }

    const summary = formatProcessSummaryLine(
      {
        startedAt: '2026-12-06T04:00:00Z',
        endedAt: '2026-12-06T04:00:42Z',
        status: 'completed',
        toolCalls: 3,
      },
      items,
    );
    expect(summary).toBe('已用时 42 秒 · 思考 1 次 · 调用 3 次工具');
  });

  it('P2：applyCycleStreamEvent 正确归并思考增量、工具前短语与最终流式正文', () => {
    let state = applyCycleStreamEvent(undefined, { cycle_id: 'C-S1', seq: 1, kind: 'reasoning', delta: '第一步', turn: 0 }, toolLabel);
    state = applyCycleStreamEvent(state, { cycle_id: 'C-S1', seq: 2, kind: 'reasoning', delta: '查文件', turn: 0 }, toolLabel);
    state = applyCycleStreamEvent(state, { cycle_id: 'C-S1', seq: 3, kind: 'text', delta: '我先看看。', turn: 0 }, toolLabel);
    state = applyCycleStreamEvent(state, { cycle_id: 'C-S1', seq: 4, kind: 'tool_start', tool: 'guard_status', delta: '检查安全状态', turn: 0 }, toolLabel);
    state = applyCycleStreamEvent(state, { cycle_id: 'C-S1', seq: 5, kind: 'tool_end', tool: 'guard_status', delta: '检查安全状态', ok: true, result_code: 'ok', turn: 0 }, toolLabel);
    state = applyCycleStreamEvent(state, { cycle_id: 'C-S1', seq: 6, kind: 'text', delta: '最终', turn: 1 }, toolLabel);
    state = applyCycleStreamEvent(state, { cycle_id: 'C-S1', seq: 7, kind: 'text', delta: '回复', turn: 1 }, toolLabel);

    expect(extractLiveStreamingReply(state)).toBe('最终回复');
    const items = buildCycleProcessItems([], state, toolLabel);
    expect(items.map((x) => x.kind)).toEqual(['reasoning', 'thought', 'tool_group']);
    if (items[0]?.kind === 'reasoning') expect(items[0].text).toBe('第一步查文件');
    if (items[1]?.kind === 'thought') expect(items[1].text).toBe('我先看看。');
  });

  it('extractCycleReply 存在多条 reply 步骤时只取最后一轮面向主人的总结正文，不重复拼接', () => {
    const cycle = makeCycle({
      steps: [
        { at: '2026-12-06T04:00:01Z', phase: 'decide', step_kind: 'thought', summary: '我先去读一下手册。' },
        { at: '2026-12-06T04:00:02Z', phase: 'reply', summary: '中间过渡段。' },
        { at: '2026-12-06T04:00:05Z', phase: 'reply', summary: '最终总结：已完成全部检查。' },
      ],
    });
    const res = extractCycleReply(cycle);
    expect(res).toEqual({
      text: '最终总结：已完成全部检查。',
      at: '2026-12-06T04:00:05Z',
      isReplyPhase: true,
    });
  });
});
