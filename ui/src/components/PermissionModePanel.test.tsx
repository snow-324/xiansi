import { act, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { PermissionModePanel } from './PermissionModePanel';
import { callsOf, mock, renderWith } from '../test/helpers';

describe('全权限倒计时', () => {
  it('显示剩余时间，每秒递减；走完后向 Guard 重新读取模式', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-12-02T10:00:00Z'));
    const b = mock({ scenario: 'full_access_countdown', now: () => new Date() });
    const p = { ...b.data.overview.permission, mode: 'FullAccess' as const, expires_at: '2026-12-02T12:00:00Z' };
    renderWith(<PermissionModePanel permission={p} />, b);
    expect(screen.getByTestId('full-access-countdown')).toHaveTextContent('2:00:00 后自动回到沙箱');
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(screen.getByTestId('full-access-countdown')).toHaveTextContent('1:59:59');
    act(() => {
      vi.advanceTimersByTime(65 * 60 * 1000);
    });
    expect(screen.getByTestId('full-access-countdown')).toHaveTextContent('0:54:59');
    act(() => {
      vi.advanceTimersByTime(55 * 60 * 1000);
    });
    expect(screen.getByTestId('full-access-countdown')).toHaveTextContent('0:00:00');
    await act(async () => {
      await vi.runOnlyPendingTimersAsync();
    });
    expect(callsOf(b, 'mode.get').length).toBeGreaterThan(0);
  });

  it('一直开着时没有倒计时，明确写「一直开着」', () => {
    const b = mock();
    renderWith(<PermissionModePanel permission={{ ...b.data.overview.permission, mode: 'FullAccess', expires_at: null }} />, b);
    expect(screen.queryByTestId('full-access-countdown')).toBeNull();
    expect(screen.getByText(/一直开着/)).toBeInTheDocument();
  });
});

describe('打开全权限', () => {
  it('先提示代价（含文件历史记录建议），勾选「我已了解」才能打开，并带上小时数', async () => {
    const b = mock();
    renderWith(<PermissionModePanel permission={b.data.overview.permission} />, b);
    await userEvent.click(screen.getByRole('button', { name: /打开全权限/ }));
    const dialog = await screen.findByRole('alertdialog');
    expect(dialog).toHaveTextContent('只能靠规则分类器尽力拦截');
    expect(dialog).toHaveTextContent('提示注入');
    expect(dialog).toHaveTextContent('文件历史记录');
    const go = screen.getByRole('button', { name: /打开全权限（2 小时后回到沙箱）/ });
    expect(go).toBeDisabled();
    await userEvent.click(screen.getByRole('checkbox', { name: '我已了解上面的代价' }));
    expect(go).toBeEnabled();
    await userEvent.click(go);
    await waitFor(() => expect(callsOf(b, 'mode.set')).toEqual([{ mode: 'full_access', hours: 2 }]));
    expect(b.data.overview.permission.mode).toBe('FullAccess');
  });

  it('选「一直开着」时不带 hours', async () => {
    const b = mock();
    renderWith(<PermissionModePanel permission={b.data.overview.permission} />, b);
    await userEvent.click(screen.getByRole('button', { name: /打开全权限/ }));
    await userEvent.click(await screen.findByRole('radio', { name: /一直开着/ }));
    await userEvent.click(screen.getByRole('checkbox', { name: '我已了解上面的代价' }));
    await userEvent.click(screen.getByRole('button', { name: '打开全权限（一直开着）' }));
    await waitFor(() => expect(callsOf(b, 'mode.set')).toEqual([{ mode: 'full_access' }]));
  });

  it('切回沙箱一点就生效', async () => {
    const b = mock({ scenario: 'full_access_countdown' });
    renderWith(<PermissionModePanel permission={b.data.overview.permission} />, b);
    await userEvent.click(screen.getByRole('button', { name: '切回沙箱' }));
    await waitFor(() => expect(callsOf(b, 'mode.set')).toEqual([{ mode: 'sandbox' }]));
  });

  it('紧急停止中不能打开全权限', () => {
    const b = mock({ scenario: 'emergency_stopped' });
    renderWith(<PermissionModePanel permission={b.data.overview.permission} />, b);
    expect(screen.getByRole('button', { name: /打开全权限/ })).toBeDisabled();
  });
});
