import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { render } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from './App';
import { callsOf, mock } from './test/helpers';

describe('紧急停止始终可见', () => {
  it('每个页面、每个场景都能看到紧急停止按钮', async () => {
    for (const scenario of ['sleeping', 'safe_mode', 'integrity_locked', 'emergency_stopped', 'full_access_countdown'] as const) {
      const b = mock({ scenario });
      const { unmount } = render(<App bridge={b} />);
      for (const tab of ['总览', /待确认卡片/, '思考日志', '设置']) {
        await userEvent.click(screen.getByRole('tab', { name: tab }));
        expect(screen.getByTestId('emergency-stop')).toBeVisible();
      }
      unmount();
    }
  });

  it('还没读到状态（Shell 无响应）时也能点', () => {
    const b = mock();
    b.call = () => new Promise(() => undefined);
    render(<App bridge={b} />);
    expect(screen.getByTestId('emergency-stop')).toBeEnabled();
  });

  it('点一次立即生效，不弹二次确认；恢复是另一个按钮', async () => {
    const b = mock({ scenario: 'full_access_countdown' });
    render(<App bridge={b} />);
    await screen.findByTestId('life-state');
    await userEvent.click(screen.getByTestId('emergency-stop'));
    await waitFor(() => expect(callsOf(b, 'emergency.stop')).toHaveLength(1));
    expect(screen.queryByRole('alertdialog')).toBeNull();
    expect(b.data.overview.permission.mode).toBe('Sandbox');
    expect(b.data.overview.permission.emergency_stopped).toBe(true);
    expect(await screen.findByText('已紧急停止')).toBeInTheDocument();
    expect(callsOf(b, 'emergency.resume')).toHaveLength(0);

    await userEvent.click(screen.getByRole('button', { name: '恢复自主' }));
    await waitFor(() => expect(callsOf(b, 'emergency.resume')).toHaveLength(1));
    // 恢复不会自动打开全权限
    expect(b.data.overview.permission.mode).toBe('Sandbox');
  });
});

describe('指令输入框', () => {
  it('「暂停」状态下也能发指令', async () => {
    const b = mock({ scenario: 'paused' });
    render(<App bridge={b} />);
    await screen.findByText(/暂停中：你的指令照常执行/);
    await userEvent.type(screen.getByRole('textbox', { name: '指令' }), '看看 D 盘还剩多少空间');
    await userEvent.click(screen.getByRole('button', { name: '发送' }));
    await waitFor(() => expect(callsOf(b, 'command.send')).toEqual([{ text: '看看 D 盘还剩多少空间' }]));
    expect(await screen.findByText(/已发送/)).toBeInTheDocument();
  });

  it('勾选删除指令时先建票据，再把票据号随指令发出', async () => {
    const b = mock();
    render(<App bridge={b} />);
    await screen.findByTestId('life-state');
    await userEvent.type(screen.getByRole('textbox', { name: '指令' }), '把下载里的旧安装包删掉');
    await userEvent.click(screen.getByRole('checkbox', { name: /这是删除指令/ }));
    await userEvent.click(screen.getByRole('button', { name: '发送' }));
    await waitFor(() => expect(callsOf(b, 'command.send')).toHaveLength(1));
    expect(callsOf(b, 'tickets.create')).toEqual([{ source: 'console', text: '把下载里的旧安装包删掉' }]);
    expect((callsOf(b, 'command.send')[0] as { ticket_id?: string }).ticket_id).toMatch(/^T-/);
  });
});

describe('其他状态', () => {
  it('完整性锁定、熔断、花费触顶、安全模式都有提示和处理入口', async () => {
    const cases: Array<[Parameters<typeof mock>[0], RegExp, string | null]> = [
      [{ scenario: 'integrity_locked' }, /完整性锁定/, '接受当前配置并解锁'],
      [{ scenario: 'breaker' }, /熔断：删除申请过多/, '复位'],
      [{ scenario: 'spend_capped' }, /花费触顶/, null],
      [{ scenario: 'safe_mode' }, /安全模式/, null],
      [{ scenario: 'yielding' }, /让路/, null],
    ];
    for (const [opts, title, button] of cases) {
      const b = mock(opts);
      const { unmount } = render(<App bridge={b} />);
      expect((await screen.findAllByText(title)).length).toBeGreaterThan(0);
      if (button) {
        await userEvent.click(screen.getByRole('button', { name: button }));
        await waitFor(() => expect(b.calls.some((c) => c.method === 'integrity.accept' || c.method === 'breakers.reset')).toBe(true));
      }
      unmount();
    }
  });
});
