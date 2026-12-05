import { screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { JournalPage } from './JournalPage';
import { mock, renderWith } from '../test/helpers';

describe('思考日志 reply 阶段展示与不可信文本隔离', () => {
  it('展示回复徽章、清洗后的 reply 正文，且不执行不可信 HTML', async () => {
    const b = mock();
    b.data.cycles = [
      {
        cycle_id: 'C-REPLY-1',
        wake_source: 'user_command',
        wake_detail: '总结今天的工作',
        started_at: '2026-12-03T11:00:00Z',
        ended_at: '2026-12-03T11:00:02Z',
        status: 'completed',
        cost_cny: 0.012,
        tool_calls: 1,
        alarm_set: null,
        steps: [
          { at: '2026-12-03T11:00:00Z', phase: 'wake', summary: '收到指令' },
          { at: '2026-12-03T11:00:01Z', phase: 'reply', summary: '今天完成了两项任务 <img src=x onerror=alert(1)>\nSLEEP' },
          { at: '2026-12-03T11:00:02Z', phase: 'commit', summary: 'llm_tool_loop' },
        ],
      },
    ];
    const { container } = renderWith(<JournalPage />, b);
    const header = await screen.findByText(/总结今天的工作/);
    expect(screen.getByText('回复')).toBeInTheDocument();
    await userEvent.click(header);

    const replyStep = await screen.findByTestId('journal-reply-step');
    expect(replyStep).toHaveTextContent('今天完成了两项任务 <img src=x onerror=alert(1)>');
    expect(replyStep).not.toHaveTextContent('SLEEP');
    expect(container.querySelector('img')).toBeNull();
  });
});
