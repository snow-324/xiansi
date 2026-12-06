import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { METHOD_COUNT, METHOD_NAMES } from './bridge/contract';
import { AuditPage } from './pages/AuditPage';
import { AutoRulesSettings } from './pages/AutoRulesSettings';
import { GamesSettings } from './pages/GamesSettings';
import { MemoryPage } from './pages/MemoryPage';
import { WorkspacePage } from './pages/WorkspacePage';
import { callsOf, mock, renderWith } from './test/helpers';

describe('M8-3 桥接契约与 84 方法一致性', () => {
  it('METHOD_NAMES 与 METHOD_COUNT 精确为 84，且包含全部 9 个 M8 方法', () => {
    expect(METHOD_COUNT).toBe(84);
    expect(METHOD_NAMES).toHaveLength(84);
    for (const m of [
      'audit.list',
      'rules.list',
      'rules.set_enabled',
      'rules.delete',
      'memory.list',
      'memory.history',
      'memory.rollback',
      'games.list',
      'games.set',
    ] as const) {
      expect(METHOD_NAMES).toContain(m);
    }
  });
});

describe('M8-3 完整导航与工作视图', () => {
  it('App 导航栏包含工作视图、记忆管理与审计日志标签页并可切换', async () => {
    const b = mock();
    renderWith(<App bridge={b} />, b);

    await userEvent.click(await screen.findByRole('tab', { name: '工作视图' }));
    expect(await screen.findByTestId('workspace-page')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('tab', { name: '记忆管理' }));
    expect(await screen.findByTestId('memory-page')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('tab', { name: '审计日志' }));
    expect(await screen.findByTestId('audit-page')).toBeInTheDocument();

    await userEvent.click(screen.getByTestId('rail-channels'));
    expect(await screen.findByTestId('bili-channel-panel')).toBeInTheDocument();
  });

  it('工作视图整合运行态、思考轨迹、虚拟桌面与成果摘要，并支持一键跳转详情页', async () => {
    const b = mock({ scenario: 'vd_active_stream' });
    const onOpen = vi.fn();
    renderWith(<WorkspacePage overview={b.data.overview} onOpen={onOpen} />, b);

    await waitFor(() => expect(callsOf(b, 'journal.list').length).toBeGreaterThanOrEqual(1));
    await waitFor(() => expect(callsOf(b, 'vd.status').length).toBeGreaterThanOrEqual(1));
    await waitFor(() => expect(callsOf(b, 'deliverables.list').length).toBeGreaterThanOrEqual(1));

    expect(screen.getByTestId('workspace-vd-card')).toHaveTextContent('季度财务汇总 - 记事本');
    expect(screen.getByTestId('workspace-deliverables-card')).toHaveTextContent('自由区成果摘要');

    await userEvent.click(screen.getByRole('button', { name: '查看虚拟桌面详情' }));
    expect(onOpen).toHaveBeenCalledWith('virtual_desktop');

    await userEvent.click(screen.getByRole('button', { name: '查看成果交付详情' }));
    expect(onOpen).toHaveBeenCalledWith('deliverables');

    await userEvent.click(screen.getByRole('button', { name: '查看完整思考日志' }));
    expect(onOpen).toHaveBeenCalledWith('journal');
  });
});

describe('M8-3 记忆管理、筛选与二次确认回滚', () => {
  it('支持按层/污点/关键词筛选，对不可信记忆文本做 UntrustedText 隔离，并支持带二次确认的一键回滚', async () => {
    const b = mock();
    const { container } = renderWith(<MemoryPage />, b);

    expect(await screen.findByTestId('memory-item-MEM-SEM-03')).toBeInTheDocument();
    const semItem = screen.getByTestId('memory-item-MEM-SEM-03');
    expect(semItem.querySelector('img')).toBeNull();
    expect(semItem.querySelector('[data-marker="bidi"]')).toHaveTextContent('⟦U+202E⟧');
    expect(container.querySelector('script')).toBeNull();

    // 按污点筛选
    await userEvent.selectOptions(screen.getByLabelText('按污点标签筛选'), 'tainted');
    await waitFor(() => expect(screen.queryByTestId('memory-item-MEM-CORE-01')).not.toBeInTheDocument());
    expect(screen.getByTestId('memory-item-MEM-SEM-03')).toBeInTheDocument();

    // 按层筛选
    await userEvent.selectOptions(screen.getByLabelText('按污点标签筛选'), 'all');
    await userEvent.selectOptions(screen.getByLabelText('按记忆层筛选'), 'core');
    await waitFor(() => expect(screen.getByTestId('memory-item-MEM-CORE-01')).toBeInTheDocument());
    expect(screen.queryByTestId('memory-item-MEM-SEM-03')).not.toBeInTheDocument();

    // 二次确认回滚历史版本
    const oldCommitCard = await screen.findByTestId('memory-commit-9f8e7d6');
    await userEvent.click(within(oldCommitCard).getByRole('button', { name: '回滚到此版本' }));
    expect(await screen.findByTestId('memory-rollback-confirm')).toBeInTheDocument();
    expect(callsOf(b, 'memory.rollback')).toHaveLength(0);

    await userEvent.type(screen.getByLabelText(/回滚说明/), '撤销误写入');
    await userEvent.click(screen.getByRole('button', { name: '确认回滚' }));

    await waitFor(() => expect(callsOf(b, 'memory.rollback')).toHaveLength(1));
    expect(callsOf(b, 'memory.rollback')[0]).toEqual({
      commit: '9f8e7d6c5b4a3210',
      reason: '撤销误写入',
    });
    expect(await screen.findByTestId('memory-rollback-success')).toHaveTextContent('已安全回滚至 9f8e7d6');
  });

  it('历史版本兼容 files_changed 为数组或数字并显示数量', async () => {
    const b = mock();
    b.data.memoryHistory = [
      {
        commit: 'aaaa11122223333',
        timestamp: '2026-12-03T10:00:00Z',
        message: '数组形式变更文件',
        files_changed: ['memory/core.md', 'memory/work.md', 'memory/sem.md'],
      },
      {
        commit: 'bbbb44455556666',
        timestamp: '2026-12-03T09:00:00Z',
        message: '数字形式变更文件',
        files_changed: 5,
      },
    ];
    renderWith(<MemoryPage />, b);
    expect(await screen.findByTestId('memory-commit-files-aaaa111')).toHaveTextContent('变更 3 个文件');
    expect(await screen.findByTestId('memory-commit-files-bbbb444')).toHaveTextContent('变更 5 个文件');
  });
});

describe('M8-3 审计浏览、完整性徽章、筛选与翻页', () => {
  it('展示 MAC 审计链头与完整性徽章，支持按结果筛选与翻页，并隔离审计文本', async () => {
    const b = mock();
    const { container } = renderWith(<AuditPage pageSize={2} />, b);

    expect(await screen.findByTestId('audit-chain-intact-badge')).toHaveTextContent('完整');
    expect(screen.getByTestId('audit-head-seq')).toHaveTextContent('#128');
    expect(container.querySelector('script')).toBeNull();
    expect(screen.getByTestId('audit-item-128')).toHaveTextContent('<script>alert(1)</script>');

    // 翻页到下一页
    const nextBtn = screen.getByRole('button', { name: '下一页' });
    await userEvent.click(nextBtn);
    expect(await screen.findByTestId('audit-item-126')).toBeInTheDocument();
    expect(screen.queryByTestId('audit-item-128')).not.toBeInTheDocument();

    // 按结果筛选
    await userEvent.selectOptions(screen.getByLabelText('按结果筛选'), 'denied');
    await waitFor(() => expect(screen.getByTestId('audit-item-126')).toBeInTheDocument());
    expect(screen.queryByTestId('audit-item-125')).not.toBeInTheDocument();
  });

  it('审计链异常时展示高危告警与异常徽章', async () => {
    const b = mock({ scenario: 'm8_audit_broken' });
    renderWith(<AuditPage />, b);

    expect(await screen.findByTestId('audit-chain-intact-badge')).toHaveTextContent('异常');
    expect(screen.getByTestId('audit-chain-broken-alert')).toHaveTextContent('审计链完整性异常');
  });
});

describe('M8-3 设置页：游戏清单校验与自动规则管理', () => {
  it('游戏清单拒绝系统进程、路径与通配符，并支持增删保存合法 .exe 进程', async () => {
    const b = mock({ scenario: 'yielding' });
    renderWith(<GamesSettings />, b);

    expect(await screen.findByTestId('games-active-badge')).toHaveTextContent('eldenring.exe');
    const input = screen.getByLabelText(/新增自定义进程/);
    const addBtn = screen.getByRole('button', { name: '添加进程' });

    // 拒绝系统进程
    await userEvent.type(input, 'explorer.exe');
    await userEvent.click(addBtn);
    expect(screen.getByText(/禁止将 Windows 系统进程/)).toBeInTheDocument();

    // 拒绝路径与通配符
    await userEvent.clear(input);
    await userEvent.type(input, 'C:\\Games\\*.exe');
    await userEvent.click(addBtn);
    expect(screen.getByText(/只允许纯 \.exe 进程名/)).toBeInTheDocument();

    // 添加合法进程并保存
    await userEvent.clear(input);
    await userEvent.type(input, 'BlackMythWukong.exe');
    await userEvent.click(addBtn);
    expect(screen.getByTestId('games-custom-list')).toHaveTextContent('BlackMythWukong.exe');

    await userEvent.click(screen.getByRole('button', { name: '移除 Balatro.exe' }));
    await userEvent.click(screen.getByRole('button', { name: '保存游戏清单' }));

    await waitFor(() => expect(callsOf(b, 'games.set')).toHaveLength(1));
    expect(callsOf(b, 'games.set')[0]).toEqual({
      custom_processes: ['HollowKnight.exe', 'BlackMythWukong.exe'],
    });
    expect(await screen.findByTestId('games-saved-status')).toHaveTextContent('已保存 2 个自定义游戏进程');
  });

  it('自动放行规则管理展示 UAC 提权提示，支持启用/停用与二次确认删除', async () => {
    const b = mock();
    renderWith(<AutoRulesSettings />, b);

    expect(await screen.findByTestId('auto-rules-uac-notice')).toHaveTextContent('Windows UAC 提权确认');
    const r2 = await screen.findByTestId('auto-rule-R-LOG-02');
    expect(r2.querySelector('b')).toBeNull();
    expect(r2).toHaveTextContent('<b>不可信名</b>');

    // 切换启用状态
    await userEvent.click(within(r2).getByRole('switch'));
    await waitFor(() => expect(callsOf(b, 'rules.set_enabled')).toHaveLength(1));
    expect(callsOf(b, 'rules.set_enabled')[0]).toEqual({ rule_id: 'R-LOG-02', enabled: true });

    // 二次确认删除
    const r1 = screen.getByTestId('auto-rule-R-TMP-01');
    await userEvent.click(within(r1).getByRole('button', { name: '删除规则' }));
    expect(await screen.findByTestId('auto-rule-delete-confirm-R-TMP-01')).toBeInTheDocument();
    expect(callsOf(b, 'rules.delete')).toHaveLength(0);

    await userEvent.click(within(screen.getByTestId('auto-rule-delete-confirm-R-TMP-01')).getByRole('button', { name: '确认删除' }));
    await waitFor(() => expect(callsOf(b, 'rules.delete')).toHaveLength(1));
    expect(callsOf(b, 'rules.delete')[0]).toEqual({ rule_id: 'R-TMP-01' });
    await waitFor(() => expect(screen.queryByTestId('auto-rule-R-TMP-01')).not.toBeInTheDocument());
  });
});
