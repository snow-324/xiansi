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

  it('发送指令后，总览页「对话与回复」自动呈现最新 reply 正文且不含 SLEEP / llm_tool_loop', async () => {
    const b = mock();
    render(<App bridge={b} />);
    await screen.findByTestId('conversation-section');
    await userEvent.type(screen.getByRole('textbox', { name: '指令' }), '汇报一下当前工作进展');
    await userEvent.click(screen.getByRole('button', { name: '发送' }));
    await waitFor(() => expect(callsOf(b, 'command.send')).toEqual([{ text: '汇报一下当前工作进展' }]));
    const feed = screen.getByTestId('conversation-feed');
    await waitFor(() => expect(feed).toHaveTextContent('收到你的指令「汇报一下当前工作进展」'));
    expect(feed).not.toHaveTextContent('SLEEP');
    expect(feed).not.toHaveTextContent('llm_tool_loop');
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

describe('重塑后的日常交互体验', () => {
  it('总览页点击快捷指令后自动填入底部输入框，可直接发送', async () => {
    const b = mock();
    render(<App bridge={b} />);
    const quickBox = await screen.findByTestId('quick-prompts');
    const firstQuick = quickBox.querySelector('button');
    expect(firstQuick).not.toBeNull();
    await userEvent.click(firstQuick!);

    const input = screen.getByRole('textbox', { name: '指令' }) as HTMLTextAreaElement;
    expect(input.value).toBe('查看 D 盘可用空间');

    await userEvent.click(screen.getByRole('button', { name: '发送' }));
    await waitFor(() => expect(callsOf(b, 'command.send')).toEqual([{ text: '查看 D 盘可用空间' }]));
  });

  it('侧边栏主题切换支持在自动/浅色/深色间切换并记忆偏好', async () => {
    window.localStorage.removeItem('xiansi.theme.mode');
    const b = mock();
    render(<App bridge={b} />);
    await screen.findByTestId('theme-switcher');
    const darkBtn = screen.getByRole('button', { name: '深色' });
    const lightBtn = screen.getByRole('button', { name: '浅色' });

    await userEvent.click(darkBtn);
    expect(darkBtn).toHaveAttribute('aria-pressed', 'true');
    expect(window.localStorage.getItem('xiansi.theme.mode')).toBe('dark');

    await userEvent.click(lightBtn);
    expect(lightBtn).toHaveAttribute('aria-pressed', 'true');
    expect(window.localStorage.getItem('xiansi.theme.mode')).toBe('light');
    window.localStorage.removeItem('xiansi.theme.mode');
  });

  it('设置页顶部展示快速定位栏并把模型接口放在最前面', async () => {
    const b = mock();
    render(<App bridge={b} />);
    await userEvent.click(screen.getByRole('tab', { name: '设置' }));
    const nav = await screen.findByTestId('settings-jump-nav');
    expect(nav).toHaveTextContent('模型接口');
    expect(nav).toHaveTextContent('花费上限');
    expect(await screen.findByTestId('model-settings')).toBeInTheDocument();
    expect(await screen.findByTestId('spend-settings')).toBeInTheDocument();
  });

  it('点击空间直达面板（Ctrl+K）支持关键词搜索并一键切换页面', async () => {
    const b = mock();
    render(<App bridge={b} />);
    await screen.findByTestId('life-state');

    await userEvent.click(screen.getByTestId('open-command-palette'));
    expect(await screen.findByTestId('command-palette')).toBeInTheDocument();

    const search = screen.getByRole('textbox', { name: '搜索命令或页面' });
    await userEvent.type(search, '记忆{Enter}');
    expect(await screen.findByTestId('memory-page')).toBeInTheDocument();
  });

  it('左侧图标导轨配页内分组标签可直接切换事项与活动子视图，无需遮罩抽屉', async () => {
    const b = mock();
    render(<App bridge={b} />);
    await screen.findByTestId('life-state');

    await userEvent.click(screen.getByTestId('rail-inbox'));
    const inboxTabs = await screen.findByTestId('domain-subtabs');
    expect(inboxTabs).toHaveTextContent('待确认卡片');
    expect(inboxTabs).toHaveTextContent('成果交付');

    await userEvent.click(screen.getByTestId('rail-activity'));
    const activityTabs = await screen.findByTestId('domain-subtabs');
    expect(activityTabs).toHaveTextContent('工作视图');
    expect(activityTabs).toHaveTextContent('虚拟桌面');
    expect(activityTabs).toHaveTextContent('思考日志');
    expect(activityTabs).not.toHaveTextContent('B 站渠道');

    // 渠道域已升级为 B 站 + QQ 并列直达
    const railChannels = screen.getByTestId('rail-channels');
    expect(railChannels).toHaveTextContent('渠道');
    await userEvent.click(railChannels);
    expect(await screen.findByTestId('bili-channel-panel')).toBeInTheDocument();
    const channelTabs = await screen.findByTestId('domain-subtabs');
    expect(channelTabs).toHaveTextContent('B 站渠道');
    expect(channelTabs).toHaveTextContent('QQ 渠道');
  });
});



