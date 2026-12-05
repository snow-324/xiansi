import { describe, expect, it } from 'vitest';
import type { Cycle } from './bridge/contract';
import { buildActivityTimeline, buildConversationTurns, cleanReplyText, extractCycleReply } from './conversation';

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
});
