import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { METHOD_COUNT, METHOD_NAMES } from './bridge/contract';
import { OverviewPage } from './pages/OverviewPage';
import { VirtualDesktopPanel } from './pages/VirtualDesktopPanel';
import { callsOf, mock, renderWith } from './test/helpers';

describe('VD-2 桥接契约与 66 方法一致性', () => {
  it('METHOD_NAMES 与 METHOD_COUNT 精确为 66，且包含全部 5 个 vd.* 方法', () => {
    expect(METHOD_COUNT).toBe(66);
    expect(METHOD_NAMES).toHaveLength(66);
    for (const m of ['vd.status', 'vd.frame', 'vd.pause', 'vd.resume', 'vd.stop'] as const) {
      expect(METHOD_NAMES).toContain(m);
    }
  });
});

describe('VD-2 导航与总览页快捷入口', () => {
  it('App 导航栏包含「虚拟桌面」标签页并可切换', async () => {
    const b = mock({ scenario: 'vd_active_stream' });
    renderWith(<App bridge={b} />, b);
    const tab = await screen.findByRole('tab', { name: '虚拟桌面' });
    await userEvent.click(tab);
    expect(await screen.findByTestId('virtual-desktop-panel')).toBeInTheDocument();
    expect(await screen.findByTestId('vd-preview-image')).toBeInTheDocument();
  });

  it('总览页展示活跃虚拟桌面状态并支持页内展开画中画（不跳转页面）', async () => {
    const b = mock({ scenario: 'vd_active_stream' });
    const onOpen = vi.fn();
    renderWith(<OverviewPage overview={b.data.overview} onOpen={onOpen} />, b);
    const sec = screen.getByTestId('virtual-desktop-section');
    await waitFor(() => expect(within(sec).getByTestId('overview-vd-state')).toHaveTextContent('运行中'));
    expect(within(sec).getByText('季度财务汇总 - 记事本')).toBeInTheDocument();
    await userEvent.click(within(sec).getByRole('button', { name: '打开画中画' }));
    expect(onOpen).not.toHaveBeenCalled();
    const pop = await screen.findByTestId('vd-inline-popover');
    expect(await within(pop).findByTestId('vd-preview-image')).toBeInTheDocument();
  });
});

describe('VD-2 虚拟桌面实时画中画、控制与 UntrustedText 隔离', () => {
  it('未启动时展示清晰空状态', async () => {
    const b = mock();
    renderWith(<VirtualDesktopPanel overview={b.data.overview} />, b);
    await waitFor(() => expect(callsOf(b, 'vd.status')).toHaveLength(1));
    expect(screen.getByTestId('vd-status-badge')).toHaveTextContent('未启动');
    expect(screen.getByTestId('vd-empty-state')).toHaveTextContent('当前没有活跃的虚拟桌面会话');
  });

  it('活跃画中画支持预览图展示、暂停、恢复与强停', async () => {
    const b = mock({ scenario: 'vd_active_stream' });
    renderWith(<VirtualDesktopPanel overview={b.data.overview} />, b);

    const img = (await screen.findByTestId('vd-preview-image')) as HTMLImageElement;
    expect(img.src).toContain('data:image/svg+xml');
    expect(screen.getByTestId('vd-status-badge')).toHaveTextContent('运行中');
    expect(screen.getByTestId('vd-window-title')).toHaveTextContent('季度财务汇总 - 记事本');
    expect(screen.getByTestId('vd-last-action')).toHaveTextContent('ValuePattern');

    // 暂停 AI 操作
    await userEvent.click(screen.getByRole('button', { name: '暂停 AI 操作' }));
    await waitFor(() => expect(callsOf(b, 'vd.pause')).toHaveLength(1));
    await waitFor(() => expect(screen.getByTestId('vd-status-badge')).toHaveTextContent('已暂停'));

    // 恢复运行
    await userEvent.click(screen.getByRole('button', { name: '恢复运行' }));
    await waitFor(() => expect(callsOf(b, 'vd.resume')).toHaveLength(1));
    await waitFor(() => expect(screen.getByTestId('vd-status-badge')).toHaveTextContent('运行中'));

    // 强制关闭虚拟桌面
    await userEvent.click(screen.getByRole('button', { name: '强制关闭虚拟桌面' }));
    await waitFor(() => expect(callsOf(b, 'vd.stop')).toHaveLength(1));
    await waitFor(() => expect(screen.getByTestId('vd-status-badge')).toHaveTextContent('未启动'));
    expect(screen.getByTestId('vd-empty-state')).toBeInTheDocument();
  });

  it('uia_unsupported_surface 时弹出中文降级提示，并对窗口标题做 UntrustedText 隔离', async () => {
    const b = mock({ scenario: 'vd_uia_unsupported' });
    const { container } = renderWith(<VirtualDesktopPanel overview={b.data.overview} />, b);

    const alert = await screen.findByTestId('vd-uia-unsupported-alert');
    expect(alert).toHaveTextContent(
      '该窗口属于自绘界面，当前无法通过无输入 UIA 操作；你可以通过上方画面查看当前状态，或在主桌面直接下新指令',
    );

    const titleEl = screen.getByTestId('vd-window-title');
    expect(titleEl).toHaveTextContent('自绘工作台 <b>预览</b>');
    expect(titleEl.querySelector('b')).toBeNull();
    expect(titleEl.querySelector('[data-marker="bidi"]')).toHaveTextContent('⟦U+202E⟧');
    expect(container.querySelector('script')).toBeNull();
  });
});
