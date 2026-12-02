import { act, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { CardsPage } from './CardsPage';
import { callsOf, mock, renderWith } from '../test/helpers';

async function openPage() {
  const b = mock();
  renderWith(<CardsPage />, b);
  await screen.findByTestId('delete-section');
  return b;
}

describe('批量确认只发送你看过的卡片号（RT-05）', () => {
  it('请求里显式带上看过的删除卡片号，不含越权卡片，也不含批次里非待确认的卡片', async () => {
    const b = await openPage();
    const batch = screen.getByTestId('batch-B-0412');
    const shown = within(batch)
      .getAllByRole('article')
      .map((a) => a.getAttribute('data-testid')!.replace('card-', ''));
    await userEvent.click(screen.getByTestId('batch-confirm-B-0412'));
    await waitFor(() => expect(callsOf(b, 'batches.confirm_all')).toHaveLength(1));
    const sent = callsOf(b, 'batches.confirm_all')[0] as { batch_id: string; card_ids: string[] };
    expect(sent.batch_id).toBe('B-0412');
    expect(sent.card_ids.sort()).toEqual(['D-3V7S', 'D-4W8T', 'D-5X9U']);
    expect(sent.card_ids.every((id) => shown.includes(id))).toBe(true);
    // 同一批次里的越权卡片（E-7Q2M、E-8R3N、E-6N1K）绝不进入批量确认
    expect(sent.card_ids.some((id) => id.startsWith('E-'))).toBe(false);
  });

  it('你打开页面之后才加进批次的卡片：被标出、不计入批量确认；点「我已看过」之后才计入', async () => {
    const b = await openPage();
    let added: string[] = [];
    act(() => {
      added = b.simulateNewCards('B-0412');
    });
    expect(await screen.findByTestId('unseen-banner')).toHaveTextContent('2 张卡片是在你打开这个页面之后才加进来的');
    expect(await screen.findByTestId('batch-fresh-B-0412')).toHaveTextContent('又加进了 1 张');
    expect(screen.getByTestId(`card-${added[0]}`)).toHaveTextContent('你打开页面之后新加入');

    await userEvent.click(screen.getByTestId('batch-confirm-B-0412'));
    await waitFor(() => expect(callsOf(b, 'batches.confirm_all')).toHaveLength(1));
    const first = callsOf(b, 'batches.confirm_all')[0] as { card_ids: string[] };
    expect(first.card_ids).not.toContain(added[0]);
    expect(first.card_ids).not.toContain(added[1]);
    // 后加的那张仍待确认
    expect(b.data.cards.find((c) => c.card_id === added[0])!.state).toBe('Pending');

    await userEvent.click(screen.getByRole('button', { name: '我已看过新加入的卡片' }));
    await waitFor(() => expect(screen.queryByTestId('unseen-banner')).toBeNull());
    await userEvent.click(screen.getByTestId('batch-confirm-B-0412'));
    await waitFor(() => expect(callsOf(b, 'batches.confirm_all')).toHaveLength(2));
    const second = callsOf(b, 'batches.confirm_all')[1] as { card_ids: string[] };
    expect(second.card_ids).toEqual([added[0]]);
  });

  it('批量拒绝同样只带看过的卡片号', async () => {
    const b = await openPage();
    act(() => {
      b.simulateNewCards('B-0414');
    });
    await screen.findByTestId('batch-fresh-B-0414');
    await userEvent.click(screen.getByTestId('batch-reject-B-0414'));
    await waitFor(() => expect(callsOf(b, 'batches.reject_all')).toHaveLength(1));
    const sent = callsOf(b, 'batches.reject_all')[0] as { card_ids: string[] };
    expect(sent.card_ids.length).toBeGreaterThan(0);
    expect(sent.card_ids.some((id) => id.includes('NEW'))).toBe(false);
  });

  it('越权卡片和删除卡片分开展示', async () => {
    await openPage();
    const esc = screen.getByTestId('escalation-section');
    const del = screen.getByTestId('delete-section');
    expect(within(esc).getAllByRole('article').every((a) => a.getAttribute('aria-label')!.startsWith('越权请求卡片'))).toBe(true);
    expect(within(del).getAllByRole('article').every((a) => a.getAttribute('aria-label')!.startsWith('删除卡片'))).toBe(true);
  });
});

describe('永久删除要两步', () => {
  it('第一步只申请确认码，不删除；第二步在醒目面板里带确认码执行', async () => {
    const b = await openPage();
    const card = screen.getByTestId('card-D-4W8T');
    await userEvent.click(within(card).getByRole('button', { name: /永久删除/ }));

    await waitFor(() => expect(callsOf(b, 'cards.confirm')).toEqual([{ card_id: 'D-4W8T', permanent: true }]));
    expect(callsOf(b, 'cards.confirm_permanent')).toHaveLength(0);
    expect(b.data.cards.find((c) => c.card_id === 'D-4W8T')!.state).toBe('AwaitingPermanentConfirm');

    const panel = await within(screen.getByTestId('card-D-4W8T')).findByTestId('permanent-confirm');
    expect(panel).toHaveTextContent('删了就找不回来');
    await userEvent.click(within(panel).getByRole('button', { name: '确认永久删除' }));

    await waitFor(() => expect(callsOf(b, 'cards.confirm_permanent')).toHaveLength(1));
    const p = callsOf(b, 'cards.confirm_permanent')[0] as { card_id: string; nonce: string };
    expect(p.card_id).toBe('D-4W8T');
    expect(p.nonce).toMatch(/^N-/);
    await waitFor(() => expect(b.data.cards.find((c) => c.card_id === 'D-4W8T')!.state).toBe('PermanentlyDeleted'));
  });

  it('可以在第二步取消，回到待确认', async () => {
    const b = await openPage();
    await userEvent.click(within(screen.getByTestId('card-D-4W8T')).getByRole('button', { name: /永久删除/ }));
    const panel = await within(screen.getByTestId('card-D-4W8T')).findByTestId('permanent-confirm');
    await userEvent.click(within(panel).getByRole('button', { name: '取消，回到待确认' }));
    await waitFor(() => expect(b.data.cards.find((c) => c.card_id === 'D-4W8T')!.state).toBe('Pending'));
    expect(callsOf(b, 'cards.confirm_permanent')).toHaveLength(0);
  });

  it('控制台重新打开后没有确认码：不给「确认永久删除」按钮，只能取消重来', async () => {
    await openPage();
    const panel = within(screen.getByTestId('card-D-8A2X')).getByTestId('permanent-confirm');
    expect(within(panel).queryByRole('button', { name: '确认永久删除' })).toBeNull();
    expect(within(panel).getByRole('button', { name: '取消，回到待确认' })).toBeEnabled();
  });
});

describe('历史', () => {
  it('能看到已处理的卡片和历史决定', async () => {
    await openPage();
    await userEvent.click(screen.getByRole('tab', { name: '已处理与历史决定' }));
    expect(await screen.findByTestId('card-D-0C4Z')).toHaveTextContent('回收站回执');
    expect(await screen.findByTestId('decisions')).toHaveTextContent('你（批量）');
  });
});
