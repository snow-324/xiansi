import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { DeliverablesPanel } from './pages/DeliverablesPanel';
import { OverviewPage } from './pages/OverviewPage';
import { SettingsPage } from './pages/SettingsPage';
import { SkillsPanel } from './pages/SkillsPanel';
import { callsOf, mock, renderWith } from './test/helpers';

describe('M6-4 成果交付卡片（防调包提示与受污染警示）', () => {
  it('展示文件清单与 SHA-256 短指纹、受污染警示条，并支持同意交付与拒绝', async () => {
    const b = mock({ scenario: 'm6_deliverables' });
    const { container } = renderWith(<DeliverablesPanel />, b);

    const cleanCard = await screen.findByTestId('deliverable-DLV-CLEAN-01');
    expect(within(cleanCard).getByText(/SHA-256: 3f5b8c2e9a7d/)).toBeInTheDocument();

    const taintedCard = screen.getByTestId('deliverable-DLV-TAINTED-01');
    expect(within(taintedCard).getByTestId('deliverable-taint-warning')).toHaveTextContent('已标污');
    expect(container.querySelector('img')).toBeNull();

    // 同意干净卡片交付
    await userEvent.click(within(cleanCard).getByRole('button', { name: /同意交付/ }));
    await waitFor(() => expect(callsOf(b, 'deliverables.approve')).toEqual([{ deliverable_id: 'DLV-CLEAN-01' }]));
    await waitFor(() => expect(within(screen.getByTestId('deliverable-DLV-CLEAN-01')).getByTestId('deliverable-status')).toHaveTextContent('已交付'));

    // 拒绝受污染卡片
    await userEvent.click(within(screen.getByTestId('deliverable-DLV-TAINTED-01')).getByRole('button', { name: '拒绝' }));
    await waitFor(() => expect(callsOf(b, 'deliverables.reject')).toHaveLength(1));
  });

  it('审批前源文件被篡改（source_tampered）时清晰提示卡片已作废', async () => {
    const b = mock({ scenario: 'm6_deliverables' });
    renderWith(<DeliverablesPanel />, b);

    const tamperCard = await screen.findByTestId('deliverable-DLV-TAMPER-01');
    await userEvent.click(within(tamperCard).getByRole('button', { name: /同意交付/ }));

    await waitFor(() => {
      const updated = screen.getByTestId('deliverable-DLV-TAMPER-01');
      expect(within(updated).getByTestId('deliverable-status')).toHaveTextContent('已作废');
      expect(within(updated).getByTestId('deliverable-invalidated-banner')).toHaveTextContent('文件在审批前已变动，卡片已作废');
    });
  });
});

describe('M6-4 技能管理与受污染待审（UntrustedText 隔离与只追加账本）', () => {
  it('突出提示受污染待审技能，展开正文经 UntrustedText 渲染防 XSS，支持批准转正与查看账本', async () => {
    const b = mock({ scenario: 'm6_tainted_skills' });
    const { container } = renderWith(<SkillsPanel />, b);

    const pendingCard = await screen.findByTestId('skill-SK-PENDING-01');
    expect(within(pendingCard).getByTestId('skill-pending-warning')).toHaveTextContent('来自受污染周期，批准前不会生效');

    // 展开正文：验证包含原始文本且绝无真实 script / img 节点
    await userEvent.click(within(pendingCard).getByRole('button', { name: '查看正文' }));
    const contentBox = await screen.findByTestId('skill-content-SK-PENDING-01');
    expect(contentBox).toHaveTextContent('<script>window.__pwn_skill=1</script>');
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();

    // 批准转正
    await userEvent.click(within(pendingCard).getByRole('button', { name: '批准转正' }));
    await waitFor(() => expect(callsOf(b, 'skills.approve')).toHaveLength(1));
    await waitFor(() => expect(within(screen.getByTestId('skill-SK-PENDING-01')).getByTestId('skill-status')).toHaveTextContent('已生效'));

    // 查看只追加账本
    await userEvent.click(within(screen.getByTestId('skill-SK-PENDING-01')).getByRole('button', { name: '查看账本' }));
    const ledgerBox = await screen.findByTestId('skill-ledger-SK-PENDING-01');
    expect(ledgerBox).toHaveTextContent('[approved]');
    expect(ledgerBox).toHaveTextContent('[proposed]');
  });
});

describe('M6-4 设置页出站代理白/黑名单与总览页自由区容量提醒', () => {
  it('展示代理运行状态与 UAC 提示，拦截非法端口，合法保存调用 net_proxy.rules.set', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);

    const sec = await screen.findByTestId('net-proxy-rules-settings');
    expect(within(sec).getByTestId('net-proxy-status')).toHaveTextContent('运行中（127.0.0.1:51822）');
    expect(within(sec).getByText(/Windows UAC 确认窗口/)).toBeInTheDocument();

    const portsInput = within(sec).getByTestId('net-proxy-ports-input');
    await userEvent.clear(portsInput);
    await userEvent.type(portsInput, '99999');
    expect(within(sec).getByRole('button', { name: '保存出站代理规则' })).toBeDisabled();

    await userEvent.clear(portsInput);
    await userEvent.type(portsInput, '80, 443, 8443');
    await userEvent.click(within(sec).getByRole('button', { name: '保存出站代理规则' }));

    await waitFor(() =>
      expect(callsOf(b, 'net_proxy.rules.set')).toEqual([
        {
          platform_allowlist: ['bilibili.com', '*.bilibili.com', 'github.com', '*.github.com'],
          sandbox_blocklist: ['evil.invalid', 'tracker.example'],
          allowed_ports: [80, 443, 8443],
        },
      ]),
    );
  });

  it('总览页在出现 free_zone_size_warning 时展示温和清晰的中文提醒', () => {
    const b = mock({ scenario: 'm6_free_zone_warning' });
    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);

    const banner = screen.getByTestId('free-zone-size-warning');
    expect(banner).toHaveTextContent('自由区容量提醒');
    expect(banner).toHaveTextContent('超过 20 GB');
    expect(banner).toHaveTextContent('23.4 GB');
  });
});
