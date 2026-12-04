import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { EscalationCardView, type CardHandlers } from './components/CardViews';
import { PermissionModePanel } from './components/PermissionModePanel';
import { OverviewPage } from './pages/OverviewPage';
import { SettingsPage } from './pages/SettingsPage';
import { baseCard, callsOf, mock, renderWith } from './test/helpers';
import type { Card } from './bridge/contract';

const cardHandlers = (): CardHandlers => ({
  confirm: vi.fn(),
  reject: vi.fn(),
  requestPermanent: vi.fn(),
  confirmPermanent: vi.fn(),
  cancelPermanent: vi.fn(),
  restore: vi.fn(),
});

describe('M7-5 关键权限命令卡片（run_command）与 UntrustedText 隔离', () => {
  const cmdCard: Card = baseCard({
    card_id: 'E-CMD-XSS',
    kind: 'escalation',
    origin: 'escalation:run_command',
    original_path: 'D:\\Xiansi\\Playground',
    zone: 'Z3Free',
    note: 'high_risk_command',
    reason: '清理临时文件',
    action: {
      tool: 'run_command',
      targets: [],
      consequences: [],
      shell: 'powershell',
      command: 'Remove-Item -Recurse -Force "D:\\temp\\<img src=x onerror=window.__pwn_cmd=1>\\u202Etxt"',
      working_dir: 'D:\\Xiansi\\Playground',
      categories: ['permanent_delete', 'obfuscated_or_encoded'],
      review_summary: 'Pipeline(1): Remove-Item <b>forced</b>',
      reviewer_verdict: '检测到强制递归删除，存在不可逆风险。<script>window.__pwn_rev=1</script>',
      rules_version: 'm7-1.0',
    },
  });

  it('展示解释器、命令原文（纯文本防 XSS/bidi）、工作目录、风险分类、语法树摘要与审查参考意见', () => {
    const { container } = renderWith(<EscalationCardView card={cmdCard} handlers={cardHandlers()} />);
    const card = screen.getByTestId('card-E-CMD-XSS');
    expect(within(card).getByText('关键权限命令')).toBeInTheDocument();
    expect(within(card).getByTestId('field-shell')).toHaveTextContent('Windows PowerShell 5.1');
    expect(within(card).getByTestId('field-working-dir')).toHaveTextContent('D:\\Xiansi\\Playground');
    expect(within(card).getByTestId('field-categories')).toHaveTextContent('永久删除');
    expect(within(card).getByTestId('field-categories')).toHaveTextContent('混淆 / 编码执行');
    expect(within(card).getByTestId('field-command')).toHaveTextContent('<img src=x onerror=window.__pwn_cmd=1>');
    expect(within(card).getByTestId('field-review-summary')).toHaveTextContent('Pipeline(1): Remove-Item <b>forced</b>');
    expect(within(card).getByTestId('field-reviewer-verdict')).toHaveTextContent('检测到强制递归删除');
    expect(within(card).getByText(/审查模型意见（仅作参考意见，最终由你决定）/)).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('b')).toBeNull();
  });
});

describe('M7-5 完整性锁定基线核对弹窗（TOFU 作废闭环）', () => {
  it('打开核对弹窗调用 integrity.verify，展示哈希与分区摘要，确认后调用 integrity.accept', async () => {
    const b = mock({ scenario: 'integrity_locked' });
    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    await userEvent.click(screen.getByRole('button', { name: '查看配置基线并确认解锁' }));
    const dialog = await screen.findByTestId('integrity-baseline-dialog');
    await waitFor(() => expect(callsOf(b, 'integrity.verify')).toHaveLength(1));
    expect(within(dialog).getByTestId('baseline-config-hash')).toHaveTextContent('7f8e9d0c1b2a3f4e');
    expect(within(dialog).getByText(/禁区（Z0）/)).toBeInTheDocument();
    expect(within(dialog).getByText(/Windows UAC 确认窗口/)).toBeInTheDocument();
    await userEvent.click(within(dialog).getByRole('button', { name: '确认基线并解锁' }));
    await waitFor(() => expect(callsOf(b, 'integrity.accept')).toHaveLength(1));
  });
});

describe('M7-5 总览页安全状态、伪造日志告警、UAC 基线与服务告警', () => {
  it('展示审计链头、事件日志伪造红色警报、UAC 中文引导与 Guard 服务告警', () => {
    const b1 = mock({ scenario: 'forged_witness' });
    const { unmount: u1 } = renderWith(<OverviewPage overview={b1.data.overview} onOpen={() => undefined} />, b1);
    expect(screen.getByTestId('audit-head')).toHaveTextContent('#128 · a4f9c2e108b73d56');
    expect(screen.getByTestId('forged-witness-alert')).toHaveTextContent('伪造的事件日志见证条目');
    u1();

    const b2 = mock({ scenario: 'uac_non_compliant' });
    const { unmount: u2 } = renderWith(<OverviewPage overview={b2.data.overview} onOpen={() => undefined} />, b2);
    const uacAlert = screen.getByTestId('uac-baseline-alert');
    expect(uacAlert).toHaveTextContent('控制面板 → 用户账户 → 更改用户账户控制设置');
    expect(uacAlert).toHaveTextContent('始终通知');
    u2();

    const b3 = mock({ scenario: 'guard_service_down' });
    renderWith(<OverviewPage overview={b3.data.overview} onOpen={() => undefined} />, b3);
    expect(screen.getByTestId('guard-service-alert')).toHaveTextContent('Guard 服务（XiansiGuard）已停止');
  });
});

describe('M7-5 设置页：机外 HTTPS 见证与显式出站代理校验', () => {
  it('机外见证拒绝非 https 远端与 userinfo/#；保存后仅显示主机名、清空密码框且永不回显密钥，支持测试推送与关闭', async () => {
    const b = mock();
    const { container } = renderWith(<SettingsPage overview={b.data.overview} />, b);
    const sec = await screen.findByTestId('witness-settings');
    const urlInput = within(sec).getByTestId('witness-url-input') as HTMLInputElement;
    expect(urlInput.type).toBe('password');

    await userEvent.type(urlInput, 'http://api.day.app/secret-token/');
    expect(within(sec).getByRole('button', { name: '保存机外见证' })).toBeDisabled();
    expect(callsOf(b, 'witness.set')).toHaveLength(0);

    await userEvent.clear(urlInput);
    const secretUrl = 'https://api.day.app/SUPER_SECRET_PUSH_KEY_999/';
    await userEvent.type(urlInput, secretUrl);
    await userEvent.click(within(sec).getByRole('button', { name: '保存机外见证' }));

    await waitFor(() => expect(callsOf(b, 'witness.set')).toHaveLength(1));
    expect(urlInput.value).toBe('');
    expect(container.innerHTML).not.toContain('SUPER_SECRET_PUSH_KEY_999');
    expect(await within(sec).findByTestId('witness-host')).toHaveTextContent('api.day.app');

    await userEvent.click(within(sec).getByRole('button', { name: '发送测试推送' }));
    await waitFor(() => expect(callsOf(b, 'witness.test')).toHaveLength(1));
    expect(await within(sec).findByTestId('witness-test-result')).toHaveTextContent('HTTP 200');

    await userEvent.click(within(sec).getByRole('button', { name: '关闭机外见证' }));
    await waitFor(() => expect(callsOf(b, 'witness.set')).toHaveLength(2));
    expect(callsOf(b, 'witness.set')[1]).toEqual({ mode: 'off' });
  });

  it('显式出站代理拒绝非法地址、接受回环 http 并支持关闭', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const sec = await screen.findByTestId('proxy-settings');
    const input = within(sec).getByTestId('proxy-url-input');

    await userEvent.type(input, 'http://192.168.1.5:7897');
    expect(within(sec).getByRole('button', { name: '保存代理' })).toBeDisabled();

    await userEvent.clear(input);
    await userEvent.type(input, 'http://127.0.0.1:7897');
    await userEvent.click(within(sec).getByRole('button', { name: '保存代理' }));
    await waitFor(() => expect(callsOf(b, 'proxy.set')).toEqual([{ mode: 'set', proxy_url: 'http://127.0.0.1:7897' }]));
    expect(await within(sec).findByTestId('proxy-url-value')).toHaveTextContent('http://127.0.0.1:7897');

    await userEvent.click(within(sec).getByRole('button', { name: '关闭代理' }));
    await waitFor(() => expect(callsOf(b, 'proxy.set')).toHaveLength(2));
    expect(callsOf(b, 'proxy.set')[1]).toEqual({ mode: 'off' });
  });
});

describe('M7-5 全权限面板：UAC 提示与机外见证缺口非阻断提示', () => {
  it('弹窗提示将弹出一次 Windows UAC；未配机外见证开启全权限时非阻断提示缺口', async () => {
    const b = mock();
    renderWith(<PermissionModePanel permission={b.data.overview.permission} fullAccessWitnessGap={false} />, b);
    await userEvent.click(screen.getByRole('button', { name: /打开全权限/ }));
    expect(await screen.findByTestId('uac-confirm-hint')).toHaveTextContent('将弹出一次 Windows UAC 确认窗口');
    await userEvent.click(screen.getByRole('checkbox', { name: '我已了解上面的代价' }));
    await userEvent.click(screen.getByRole('button', { name: /打开全权限（2 小时后回到沙箱）/ }));
    await waitFor(() => expect(b.data.overview.permission.mode).toBe('FullAccess'));
    expect(b.data.overview.full_access_witness_gap).toBe(true);
  });
});
