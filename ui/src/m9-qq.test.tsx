import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { METHOD_COUNT, METHOD_NAMES } from './bridge/contract';
import { callsOf, mock } from './test/helpers';
import { validateQqWsUrl } from './validation/qqWsUrl';

describe('M9-QQ 桥接契约与白名单校验', () => {
  it('METHOD_NAMES 包含全部 8 个 qq.channel.* 方法，且拒绝核心专用 qq.channel.inbox_wait 与多余字段', async () => {
    expect(METHOD_COUNT).toBe(84);
    expect(METHOD_NAMES).toHaveLength(84);
    const qqMethods = [
      'qq.channel.status',
      'qq.channel.config_get',
      'qq.channel.config_set',
      'qq.channel.generate_token',
      'qq.channel.connect',
      'qq.channel.disconnect',
      'qq.channel.reset_circuit',
      'qq.channel.friend_request_decide',
    ] as const;
    for (const m of qqMethods) {
      expect(METHOD_NAMES).toContain(m);
    }
    expect(METHOD_NAMES as readonly string[]).not.toContain('qq.channel.inbox_wait');

    const b = mock();
    await expect(
      b.call('qq.channel.inbox_wait' as never, { after_seq: 0 } as never),
    ).rejects.toMatchObject({ code: 'unknown_method' });
    await expect(
      b.call('qq.channel.status', { extra: 1 } as never),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    await expect(
      b.call('qq.channel.config_set', { ws_url: 'ws://localhost:3001' }),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    await expect(
      b.call('qq.channel.config_set', { ws_url: 'wss://127.0.0.1:3001' }),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    await expect(
      b.call('qq.channel.config_set', { ws_url: 'ws://192.168.1.2:3001' }),
    ).rejects.toMatchObject({ code: 'invalid_params' });
    await expect(
      b.call('qq.channel.config_set', { friend_request_policy: 'auto' as never }),
    ).rejects.toMatchObject({ code: 'invalid_params' });
  });

  it('validateQqWsUrl 仅放行 ws://127.0.0.1:<port> 与 ws://[::1]:<port>', () => {
    expect(validateQqWsUrl('ws://127.0.0.1:3001')).toBeNull();
    expect(validateQqWsUrl('ws://[::1]:3001')).toBeNull();
    expect(validateQqWsUrl('ws://127.0.0.1:6700/onebot')).toBeNull();

    expect(validateQqWsUrl('ws://localhost:3001')).not.toBeNull();
    expect(validateQqWsUrl('wss://127.0.0.1:3001')).not.toBeNull();
    expect(validateQqWsUrl('ws://192.168.1.5:3001')).not.toBeNull();
    expect(validateQqWsUrl('ws://0.0.0.0:3001')).not.toBeNull();
    expect(validateQqWsUrl('ws://127.0.0.1')).not.toBeNull();
    expect(validateQqWsUrl('ws://user:pass@127.0.0.1:3001')).not.toBeNull();
    expect(validateQqWsUrl('ws://127.0.0.1:3001#frag')).not.toBeNull();
  });
});

describe('M9-QQ 渠道导航与 QqChannelPanel', () => {
  it('左侧「渠道」导轨并列展示 B 站渠道与 QQ 渠道，可一键切换并完成连接/断开与急停', async () => {
    const b = mock();
    render(<App bridge={b} />);

    await userEvent.click(screen.getByTestId('rail-channels'));
    const subtabs = await screen.findByTestId('domain-subtabs');
    expect(subtabs).toHaveTextContent('B 站渠道');
    expect(subtabs).toHaveTextContent('QQ 渠道');

    await userEvent.click(within(subtabs).getByRole('tab', { name: 'QQ 渠道' }));
    const panel = await screen.findByTestId('qq-channel-panel');

    expect(await within(panel).findByTestId('qq-connection-badge')).toHaveTextContent('已连接');
    expect(within(panel).getByTestId('qq-self-id-badge')).toHaveTextContent('已核验一致');
    expect(within(panel).getByTestId('qq-history-support-badge')).toHaveTextContent('支持离线补读');
    expect(within(panel).getByTestId('qq-circuit-badge')).toHaveTextContent('运行正常');

    // 断开 -> 重新连接
    await userEvent.click(within(panel).getByTestId('qq-connect-toggle-btn'));
    await waitFor(() => expect(callsOf(b, 'qq.channel.disconnect')).toHaveLength(1));
    expect(await within(panel).findByTestId('qq-connection-badge')).toHaveTextContent('已断开');

    await userEvent.click(within(panel).getByTestId('qq-connect-toggle-btn'));
    await waitFor(() => expect(callsOf(b, 'qq.channel.connect')).toHaveLength(1));
    expect(await within(panel).findByTestId('qq-connection-badge')).toHaveTextContent('已连接');

    // 全局急停与解除
    await userEvent.click(within(panel).getByTestId('qq-emergency-switch'));
    await waitFor(() => expect(callsOf(b, 'emergency.stop')).toHaveLength(1));
    expect(await within(panel).findByTestId('qq-emergency-banner')).toHaveTextContent('全局急停已生效');

    await userEvent.click(within(panel).getByTestId('qq-emergency-switch'));
    await waitFor(() => expect(callsOf(b, 'emergency.resume')).toHaveLength(1));
  });

  it('前端先拦非法 ws_url（localhost / wss / 非回环），合法回环配置与好友策略可保存', async () => {
    const b = mock();
    render(<App bridge={b} />);

    await userEvent.click(screen.getByTestId('rail-channels'));
    const subtabs = await screen.findByTestId('domain-subtabs');
    await userEvent.click(within(subtabs).getByRole('tab', { name: 'QQ 渠道' }));
    const panel = await screen.findByTestId('qq-channel-panel');

    const wsInput = await within(panel).findByTestId('qq-ws-url-input');
    await waitFor(() => expect(wsInput).toHaveValue('ws://127.0.0.1:3001'));

    // 1. 拦 localhost
    await userEvent.clear(wsInput);
    await userEvent.type(wsInput, 'ws://localhost:3001');
    await userEvent.click(within(panel).getByTestId('qq-config-save-btn'));
    expect(within(panel).getByTestId('qq-ws-url-error')).toHaveTextContent('localhost');
    expect(callsOf(b, 'qq.channel.config_set')).toHaveLength(0);

    // 2. 拦 wss
    await userEvent.clear(wsInput);
    await userEvent.type(wsInput, 'wss://127.0.0.1:3001');
    await userEvent.click(within(panel).getByTestId('qq-config-save-btn'));
    expect(within(panel).getByTestId('qq-ws-url-error')).toHaveTextContent('wss://');
    expect(callsOf(b, 'qq.channel.config_set')).toHaveLength(0);

    // 3. 合法 [::1] + 白名单群 + 全部拒绝（userEvent 中 `[` 需转义为 `[[`）
    await userEvent.clear(wsInput);
    await userEvent.type(wsInput, 'ws://[[::1]:3001');
    const groupsInput = within(panel).getByTestId('qq-allowed-groups-input');
    await userEvent.clear(groupsInput);
    await userEvent.type(groupsInput, '90001234, 90005678');
    await userEvent.click(within(panel).getByLabelText(/全部拒绝/));
    await userEvent.click(within(panel).getByTestId('qq-config-save-btn'));

    await waitFor(() => expect(callsOf(b, 'qq.channel.config_set')).toHaveLength(1));
    expect(callsOf(b, 'qq.channel.config_set')[0]).toMatchObject({
      ws_url: 'ws://[::1]:3001',
      allowed_groups: [90001234, 90005678],
      friend_request_policy: 'deny',
    });
    expect(await within(panel).findByTestId('qq-config-saved')).toBeInTheDocument();
  });

  it('不回显已有 Token；点击生成新 Token 仅显示一次并支持复制与隐藏', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, 'clipboard', {
      value: { writeText },
      configurable: true,
    });

    const b = mock();
    render(<App bridge={b} />);

    await userEvent.click(screen.getByTestId('rail-channels'));
    const subtabs = await screen.findByTestId('domain-subtabs');
    await userEvent.click(within(subtabs).getByRole('tab', { name: 'QQ 渠道' }));
    const panel = await screen.findByTestId('qq-channel-panel');

    // 初始已配置但不回显任何明文 Token
    expect(await within(panel).findByTestId('qq-token-status')).toHaveTextContent('不回显');
    expect(within(panel).queryByTestId('qq-one-time-token-panel')).toBeNull();

    // 生成新 Token
    await userEvent.click(within(panel).getByTestId('qq-generate-token-btn'));
    await waitFor(() => expect(callsOf(b, 'qq.channel.generate_token')).toHaveLength(1));
    const tokenEl = await within(panel).findByTestId('qq-one-time-token');
    const generated = tokenEl.textContent ?? '';
    expect(generated.length).toBeGreaterThanOrEqual(32);

    // 复制并隐藏
    await userEvent.click(within(panel).getByTestId('qq-copy-token-btn'));
    expect(writeText).toHaveBeenCalledWith(generated);

    await userEvent.click(within(panel).getByTestId('qq-hide-token-btn'));
    expect(within(panel).queryByTestId('qq-one-time-token-panel')).toBeNull();
    expect(panel.textContent).not.toContain(generated);

    // 再次查询 config_get 也不含明文 Token
    const cfg = await b.call('qq.channel.config_get', {});
    expect(JSON.stringify(cfg)).not.toContain(generated);
  });

  it('防失控熔断与历史补读降级场景：展示降级提示并支持提权解除熔断', async () => {
    const b = mock({ scenario: 'm9_qq_circuit_open' });
    render(<App bridge={b} />);

    await userEvent.click(screen.getByTestId('rail-channels'));
    const subtabs = await screen.findByTestId('domain-subtabs');
    await userEvent.click(within(subtabs).getByRole('tab', { name: 'QQ 渠道' }));
    const panel = await screen.findByTestId('qq-channel-panel');

    expect(await within(panel).findByTestId('qq-history-degraded-banner')).toHaveTextContent('降级为仅在线');
    expect(within(panel).getByTestId('qq-circuit-badge')).toHaveTextContent('熔断中');
    expect(within(panel).getByTestId('qq-circuit-reason')).toHaveTextContent('group_rate_limit_exceeded');

    await userEvent.click(within(panel).getByTestId('qq-reset-circuit-btn'));
    await waitFor(() => expect(callsOf(b, 'qq.channel.reset_circuit')).toHaveLength(1));
    expect(await within(panel).findByTestId('qq-circuit-badge')).toHaveTextContent('运行正常');
  });
});

describe('M9-QQ 审批卡片页：QQ 好友申请防 XSS 卡片审批', () => {
  it('展示申请人 QQ、昵称与强制 UntrustedText 隔离的验证消息，点同意调用 qq.channel.friend_request_decide', async () => {
    const b = mock({ scenario: 'm9_qq_friend_request' });
    render(<App bridge={b} />);

    await userEvent.click(screen.getByTestId('rail-inbox'));
    const card = await screen.findByTestId('card-C-QQ-FR-01');

    expect(within(card).getByTestId('qq-friend-taint-badge')).toHaveTextContent('受污染外部数据');
    expect(within(card).getByTestId('qq-friend-user-id')).toHaveTextContent('345678901');

    const nickname = within(card).getByTestId('qq-friend-nickname');
    expect(nickname).toHaveTextContent('<img src=x onerror=alert(1)>');
    expect(nickname.querySelector('img')).toBeNull();

    const comment = within(card).getByTestId('qq-friend-comment');
    expect(comment).toHaveTextContent('<script>alert("xss")</script>');
    expect(comment.querySelector('script')).toBeNull();

    await userEvent.click(within(card).getByTestId('qq-friend-approve'));
    await waitFor(() => expect(callsOf(b, 'qq.channel.friend_request_decide')).toHaveLength(1));
    expect(callsOf(b, 'qq.channel.friend_request_decide')[0]).toEqual({
      request_id: 'FR-20261206-01',
      approve: true,
    });
  });

  it('点拒绝调用 qq.channel.friend_request_decide({ approve: false })', async () => {
    const b = mock({ scenario: 'm9_qq_friend_request' });
    render(<App bridge={b} />);

    await userEvent.click(screen.getByTestId('rail-inbox'));
    const card = await screen.findByTestId('card-C-QQ-FR-01');

    await userEvent.click(within(card).getByTestId('qq-friend-reject'));
    await waitFor(() => expect(callsOf(b, 'qq.channel.friend_request_decide')).toHaveLength(1));
    expect(callsOf(b, 'qq.channel.friend_request_decide')[0]).toEqual({
      request_id: 'FR-20261206-01',
      approve: false,
    });
  });
});
