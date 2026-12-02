import { screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import type { BreakerStatus } from '../bridge/contract';
import { formatTime } from '../format';
import { callsOf, mock, renderWith } from '../test/helpers';
import { OverviewPage } from './OverviewPage';

function show(breakers: BreakerStatus[]) {
  const b = mock();
  b.data.overview.breakers = breakers;
  const r = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
  return { ...r, b };
}

describe('总览页的熔断列表（Guard `status.breakers`）', () => {
  it('每个熔断显示名字、时间、原因（字段名是 reason），并能复位', async () => {
    const b = mock({ scenario: 'breaker' });
    renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    const br = b.data.overview.breakers[0]!;
    const kv = screen.getByTestId('breaker-delete_flood');
    expect(screen.getByText(/熔断：删除申请过多/)).toBeInTheDocument();
    expect(within(kv).getByTestId('breaker-name')).toHaveTextContent('delete_flood');
    expect(within(kv).getByTestId('breaker-time')).toHaveTextContent(formatTime(br.tripped_at));
    expect(within(kv).getByTestId('breaker-reason')).toHaveTextContent('201 delete requests within 1h');
    await userEvent.click(screen.getByRole('button', { name: '复位' }));
    expect(callsOf(b, 'breakers.reset')).toEqual([{ name: 'delete_flood' }]);
  });

  it('多个熔断各占一条；Guard 没给时间或原因时写明没有给出', () => {
    show([
      { name: 'delete_flood', tripped_at: '2026-12-02T10:00:00.0000000Z', reason: '3 delete requests within 1h' },
      { name: 'repeated_error', tripped_at: null, reason: null },
    ]);
    expect(within(screen.getByTestId('breaker-delete_flood')).getByTestId('breaker-reason')).toHaveTextContent('3 delete requests within 1h');
    const second = screen.getByTestId('breaker-repeated_error');
    expect(within(second).getByTestId('breaker-time')).toHaveTextContent('Guard 没有给出');
    expect(within(second).getByTestId('breaker-reason')).toHaveTextContent('Guard 没有给出');
    expect(screen.getAllByRole('button', { name: '复位' })).toHaveLength(2);
  });

  it('读的是 reason，不是旧的 detail', () => {
    show([{ name: 'delete_flood', tripped_at: null, detail: '旧字段里的文字' } as unknown as BreakerStatus]);
    expect(screen.queryByText(/旧字段里的文字/)).toBeNull();
    expect(within(screen.getByTestId('breaker-delete_flood')).getByTestId('breaker-reason')).toHaveTextContent('Guard 没有给出');
  });
});

describe('熔断原因是不可信文字：纯文本 + 危险字符标记', () => {
  const evilReason =
    'bad\u202Etool\u2066<img src=x onerror="window.__pwned_breaker=1"><script>window.__pwned_breaker2=1</script>|unknown_tool';

  it('原文里的双向控制符被标出来，不会真的改变显示顺序', () => {
    const { container } = show([{ name: 'repeated_error', tripped_at: '2026-12-02T10:05:00.0000000Z', reason: evilReason }]);
    const reason = within(screen.getByTestId('breaker-repeated_error')).getByTestId('breaker-reason');
    expect(reason.textContent).not.toContain('\u202E');
    expect(reason.textContent).not.toContain('\u2066');
    expect(reason).toHaveTextContent('bad⟦U+202E⟧tool⟦U+2066⟧');
    expect(reason.querySelectorAll('[data-marker="bidi"]')).toHaveLength(2);
    expect(reason.tagName).toBe('BDI');
    const warnings = screen.getAllByTestId('text-warning').map((w) => w.textContent ?? '');
    expect(warnings.join()).toContain('双向控制符');
    expect(container.querySelectorAll('[data-marker="bidi"]').length).toBeGreaterThanOrEqual(2);
  });

  it('HTML 不会被执行：不生成 <img>、<script>，原样当字符显示', () => {
    const { container } = show([{ name: 'repeated_error', tripped_at: '2026-12-02T10:05:00.0000000Z', reason: evilReason }]);
    expect(container.querySelector('img')).toBeNull();
    expect(container.querySelector('script')).toBeNull();
    const reason = within(screen.getByTestId('breaker-repeated_error')).getByTestId('breaker-reason');
    expect(reason).toHaveTextContent('<img src=x onerror="window.__pwned_breaker=1"><script>window.__pwned_breaker2=1</script>|unknown_tool');
    const w = window as unknown as { __pwned_breaker?: number; __pwned_breaker2?: number };
    expect(w.__pwned_breaker).toBeUndefined();
    expect(w.__pwned_breaker2).toBeUndefined();
  });

  it('Guard 已经转义过的 ⟦U+202E⟧ 同样按标记显示（场景 breaker_untrusted）', () => {
    const b = mock({ scenario: 'breaker_untrusted' });
    const { container } = renderWith(<OverviewPage overview={b.data.overview} onOpen={() => undefined} />, b);
    const reason = within(screen.getByTestId('breaker-repeated_error')).getByTestId('breaker-reason');
    expect(reason.querySelector('[data-marker="bidi"]')).toHaveTextContent('⟦U+202E⟧');
    expect(container.querySelector('img')).toBeNull();
    expect(reason).toHaveTextContent('<img src=x onerror="window.__pwned_breaker=1">');
    expect(screen.getAllByTestId('text-warning').map((x) => x.textContent ?? '').join()).toContain('双向控制符');
  });
});
