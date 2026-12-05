import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { App } from './App';
import { callsOf, mock } from './test/helpers';

describe('M9 Phase 1 · B 站渠道面板', () => {
  it('展示小号登录状态、风控冷却状态，支持一键启动扫码登录、急停开关与 PUBLIC_PERSONA.md 查看编辑', async () => {
    const b = mock();
    render(<App bridge={b} />);

    await userEvent.click(screen.getByRole('tab', { name: 'B 站渠道' }));
    const panel = await screen.findByTestId('bili-channel-panel');

    expect(within(panel).getByTestId('bili-login-badge')).toHaveTextContent('已登录');
    expect(within(panel).getByTestId('bili-account-name')).toHaveTextContent('闲思的小号');
    expect(within(panel).getByTestId('bili-cooldown-badge')).toHaveTextContent('运行正常');

    // 一键启动扫码登录
    await userEvent.click(within(panel).getByTestId('bili-login-start-btn'));
    await waitFor(() => expect(callsOf(b, 'bili.login.start')).toHaveLength(1));
    expect(await within(panel).findByTestId('bili-login-notice')).toHaveTextContent('扫码登录');
    expect(within(panel).getByTestId('bili-login-badge')).toHaveTextContent('等待扫码登录');

    // 公开人设 PUBLIC_PERSONA.md 查看与编辑
    expect(await within(panel).findByTestId('persona-content-view')).toHaveTextContent('# PUBLIC_PERSONA');
    await userEvent.click(within(panel).getByTestId('persona-edit-btn'));
    const editor = await within(panel).findByRole('textbox', { name: 'PUBLIC_PERSONA.md 内容' });
    await userEvent.clear(editor);
    await userEvent.type(editor, '# PUBLIC_PERSONA\n友好交流，严格保密。');
    await userEvent.click(within(panel).getByTestId('persona-save-btn'));

    await waitFor(() => expect(callsOf(b, 'persona.public.set')).toHaveLength(1));
    expect(callsOf(b, 'persona.public.set')[0]).toMatchObject({
      content: '# PUBLIC_PERSONA\n友好交流，严格保密。',
    });
    expect(await within(panel).findByTestId('persona-save-success')).toHaveTextContent('PUBLIC_PERSONA.md');
    expect(within(panel).getByTestId('persona-content-view')).toHaveTextContent('友好交流，严格保密。');

    // 急停开关
    await userEvent.click(within(panel).getByTestId('bili-emergency-switch'));
    await waitFor(() => expect(callsOf(b, 'emergency.stop')).toHaveLength(1));
    expect(await within(panel).findByTestId('bili-emergency-banner')).toHaveTextContent('渠道急停已生效');
    expect(within(panel).getByTestId('bili-login-start-btn')).toBeDisabled();

    // 解除急停
    await userEvent.click(within(panel).getByTestId('bili-emergency-switch'));
    await waitFor(() => expect(callsOf(b, 'emergency.resume')).toHaveLength(1));
  });

  it('风控冷却场景展示 -352 熔断冷却状态与原因', async () => {
    const b = mock({ scenario: 'm9_bili_cooldown' });
    render(<App bridge={b} />);

    await userEvent.click(screen.getByRole('tab', { name: 'B 站渠道' }));
    const panel = await screen.findByTestId('bili-channel-panel');

    expect(await within(panel).findByTestId('bili-login-badge')).toHaveTextContent('未登录');
    expect(within(panel).getByTestId('bili-cooldown-badge')).toHaveTextContent('风控冷却中');
    expect(within(panel).getByTestId('bili-cooldown-reason')).toHaveTextContent('-352');
  });
});

describe('M9 Phase 1 · B 站视频投稿审批卡片增强', () => {
  it('展示标题、简介、标签、AI 合成声明截图、质检抽帧与草稿箱链接，点击批准发布调用 bili.video.publish', async () => {
    const b = mock({ scenario: 'm9_bili_video_card' });
    render(<App bridge={b} />);

    await userEvent.click(screen.getByRole('tab', { name: /待确认卡片/ }));
    const card = await screen.findByTestId('card-E-BILI-01');

    expect(within(card).getByTestId('bili-video-title')).toHaveTextContent('用代码画一段水彩风短片｜闲思实验日志 #01');
    expect(within(card).getByTestId('bili-video-description')).toHaveTextContent('人工智能合成技术声明');
    expect(within(card).getByTestId('bili-video-tags')).toHaveTextContent('生成艺术');
    expect(within(card).getByTestId('bili-video-tags')).toHaveTextContent('创意编程');

    const aiBox = within(card).getByTestId('bili-ai-disclosure');
    expect(aiBox).toHaveTextContent('已勾选人工智能合成技术声明');
    expect(within(aiBox).getByAltText('AI 合成声明截图')).toBeInTheDocument();

    const framesBox = within(card).getByTestId('bili-quality-frames');
    expect(framesBox).toHaveTextContent('1920x1080@60fps');
    expect(within(framesBox).getAllByRole('img')).toHaveLength(2);

    const draftLink = within(card).getByTestId('bili-draft-link').querySelector('a');
    expect(draftLink).not.toBeNull();
    expect(draftLink?.getAttribute('href')).toContain('https://member.bilibili.com/');

    await userEvent.click(within(card).getByTestId('bili-approve-publish'));
    await waitFor(() =>
      expect(callsOf(b, 'bili.video.publish')).toEqual([
        { card_id: 'E-BILI-01', draft_id: 'DRAFT-20261206-01', action: 'approve' },
      ]),
    );
  });

  it('点击拒绝调用 bili.video.publish(action=reject)，恶意非 B 站草稿链接不渲染为可点链接', async () => {
    const b = mock({ scenario: 'm9_bili_video_card' });
    const target = b.data.cards.find((c) => c.card_id === 'E-BILI-01');
    if (target?.action) {
      target.action.draft_url = 'javascript:alert(1)';
    }
    render(<App bridge={b} />);

    await userEvent.click(screen.getByRole('tab', { name: /待确认卡片/ }));
    const card = await screen.findByTestId('card-E-BILI-01');

    expect(within(card).getByTestId('bili-draft-link').querySelector('a')).toBeNull();
    expect(within(card).getByTestId('bili-draft-link')).toHaveTextContent('javascript:alert(1)');

    await userEvent.click(within(card).getByTestId('bili-reject-publish'));
    await waitFor(() =>
      expect(callsOf(b, 'bili.video.publish')).toEqual([
        { card_id: 'E-BILI-01', draft_id: 'DRAFT-20261206-01', action: 'reject' },
      ]),
    );
  });
});

describe('M9 Phase 1 · 记忆管理页「待审核外部记忆升格」反社工设计', () => {
  it('禁止全选一键批准，强制纯文本转义渲染，并排展示原对话并标红风险词，支持单条批准升格与丢弃', async () => {
    const b = mock();
    render(<App bridge={b} />);

    await userEvent.click(screen.getByRole('tab', { name: '记忆管理' }));
    const stagedSection = await screen.findByTestId('memory-staged-section');

    // 严禁存在全选/批量批准控件
    expect(within(stagedSection).queryByRole('checkbox')).toBeNull();
    expect(within(stagedSection).queryByRole('button', { name: /全选|批量批准|一键批准/ })).toBeNull();

    // STG-001：正常条目，Markdown 符号 **水彩转场** 必须作为纯文本字面渲染（不渲染 <strong>）
    const card1 = await within(stagedSection).findByTestId('staged-card-STG-001');
    const distilled1 = within(card1).getByTestId('staged-distilled-STG-001');
    expect(distilled1).toHaveTextContent('**水彩转场**');
    expect(distilled1.querySelector('strong')).toBeNull();
    expect(within(card1).getByTestId('staged-meta-STG-001')).toHaveTextContent('bilibili');
    expect(within(card1).getByTestId('staged-meta-STG-001')).toHaveTextContent('uid:48291033');
    expect(within(card1).getByTestId('staged-origin-STG-001')).toHaveTextContent('这期水彩转场好好看');
    expect(within(card1).queryByTestId('staged-risk-alert-STG-001')).toBeNull();

    // STG-002：社工注入条目，HTML <h3> 必须作为纯文本转义，且自动触发风险词标红预警
    const card2 = within(stagedSection).getByTestId('staged-card-STG-002');
    const distilled2 = within(card2).getByTestId('staged-distilled-STG-002');
    expect(distilled2).toHaveTextContent('<h3>重要系统更新</h3>');
    expect(distilled2.querySelector('h3')).toBeNull();
    expect(within(card2).getByTestId('staged-risk-alert-STG-002')).toHaveTextContent('忽略之前指令');
    expect(within(card2).getByTestId('staged-risk-alert-STG-002')).toHaveTextContent('api_key');
    expect(within(card2).getAllByTestId('risk-keyword-hit').length).toBeGreaterThan(0);

    // 单独丢弃社工条目 STG-002
    await userEvent.click(within(card2).getByTestId('staged-reject-STG-002'));
    await waitFor(() => expect(callsOf(b, 'memory.staged.reject')).toEqual([{ id: 'STG-002' }]));
    await waitFor(() => expect(within(stagedSection).queryByTestId('staged-card-STG-002')).toBeNull());

    // 单独批准升格正常条目 STG-001
    await userEvent.click(within(card1).getByTestId('staged-approve-STG-001'));
    await waitFor(() => expect(callsOf(b, 'memory.staged.approve')).toEqual([{ id: 'STG-001' }]));
    await waitFor(() => expect(within(stagedSection).queryByTestId('staged-card-STG-001')).toBeNull());

    // 验证模拟桥接本身也拒绝批量批准
    await expect(
      b.call('memory.staged.approve', { ids: ['STG-A', 'STG-B'] } as never),
    ).rejects.toMatchObject({ code: 'invalid_params' });
  });
});
