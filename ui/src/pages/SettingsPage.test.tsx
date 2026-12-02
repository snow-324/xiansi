import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { SettingsPage } from './SettingsPage';
import { TIER_LABELS } from '../format';
import { callsOf, mock, rejecting, renderWith } from '../test/helpers';

const SECRET = 'sk-test-0123456789abcdef-NOT-A-REAL-KEY';

describe('Key 不回显', () => {
  it('Key 输入框是密码框；保存后立即清空；页面上任何地方都看不到 Key；models.get 结果里没有 Key', async () => {
    const b = mock();
    const { container } = renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');
    expect(within(form).getByTestId('key-status')).toHaveTextContent('已加密保存（不显示）');
    // 已保存的 Key：默认「保留」，不会出现任何输入框或掩码值
    expect(within(form).queryByTestId('key-input')).toBeNull();

    await userEvent.click(within(form).getByRole('radio', { name: '填写新 Key' }));
    const input = within(form).getByTestId('key-input') as HTMLInputElement;
    expect(input.type).toBe('password');
    expect(input.value).toBe('');
    await userEvent.type(input, SECRET);
    await userEvent.click(within(form).getByRole('button', { name: '保存这一档' }));

    await waitFor(() => expect(callsOf(b, 'models.set')).toHaveLength(1));
    const sent = callsOf(b, 'models.set')[0] as { config: { key: { action: string; value?: string } } };
    expect(sent.config.key).toEqual({ action: 'set', value: SECRET }); // 只在这一次请求里发送

    await within(form).findByText('已保存');
    expect(within(form).queryByTestId('key-input')).toBeNull();
    expect(container.innerHTML).not.toContain(SECRET);
    expect(JSON.stringify(b.data.models)).not.toContain(SECRET);
    for (const c of b.calls.filter((x) => x.method === 'models.get')) expect(JSON.stringify(c)).not.toContain(SECRET);

    // 再切回「填写新 Key」：输入框是空的
    await userEvent.click(within(form).getByRole('radio', { name: '填写新 Key' }));
    expect((within(form).getByTestId('key-input') as HTMLInputElement).value).toBe('');
  });

  it('保存失败时 Key 也会从表单里清掉', async () => {
    const b = mock({ scenario: 'safe_mode' }); // Core 不在：models.set 失败
    const { container } = renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');
    await userEvent.click(within(form).getByRole('radio', { name: '填写新 Key' }));
    await userEvent.type(within(form).getByTestId('key-input'), SECRET);
    await userEvent.click(within(form).getByRole('button', { name: '保存这一档' }));
    await within(form).findByText(/大脑（Core）未连接/);
    expect((within(form).getByTestId('key-input') as HTMLInputElement).value).toBe('');
    expect(container.innerHTML).not.toContain(SECRET);
  });
});

describe('花费阈值', () => {
  it('每道阈值都能单独关闭，立即生效', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const row = await screen.findByTestId('threshold-hourly');
    await userEvent.click(within(row).getByRole('switch'));
    await waitFor(() => expect(callsOf(b, 'spend.set_limits')).toHaveLength(1));
    const sent = callsOf(b, 'spend.set_limits')[0] as { limits: Record<string, { enabled: boolean }> };
    expect(sent.limits.hourly!.enabled).toBe(false);
    expect(sent.limits.daily!.enabled).toBe(true);
    expect(sent.limits.monthly!.enabled).toBe(true);
  });

  it('触顶时可以临时放行（要写理由）', async () => {
    const b = mock({ scenario: 'spend_capped' });
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('override-form');
    const go = within(form).getByRole('button', { name: '临时放行' });
    expect(go).toBeDisabled();
    await userEvent.type(within(form).getByRole('textbox'), '今天要把笔记整理完');
    await userEvent.click(go);
    await waitFor(() => expect(callsOf(b, 'spend.grant_override')).toEqual([{ reason: '今天要把笔记整理完', hours: 2 }]));
  });
});

describe('大脑三档模型的 Base URL 在前端就按规则校验（第 3 条）', () => {
  const TRIAGE_URL = `${TIER_LABELS.triage} Base URL`;
  /** 清空后原样输入（`[`、`{` 在 userEvent 里是特殊符号，写两遍才是字面字符）。 */
  async function setUrl(form: HTMLElement, url: string) {
    const input = within(form).getByRole('textbox', { name: TRIAGE_URL });
    await userEvent.clear(input);
    await userEvent.type(input, url.replace(/[[{]/g, '$&$&'));
  }

  it.each(['http://api.example.com/v1', 'http://192.168.1.10:8080/v1', 'http://127.0.0.2/v1', 'http://localhost@evil.example/v1', 'file:///C:/x', 'ftp://api.example.com/'])(
    '%s：当场标红、不能保存，models.set 一次都没发',
    async (url) => {
      const b = mock();
      renderWith(<SettingsPage overview={b.data.overview} />, b);
      const form = await screen.findByTestId('tier-form-triage');
      await setUrl(form, url);
      const save = within(form).getByRole('button', { name: '保存这一档' });
      expect(save).toBeDisabled();
      expect(within(form).getByText(/只允许|不能带用户名/)).toBeInTheDocument();
      await userEvent.type(within(form).getByRole('textbox', { name: TRIAGE_URL }), '{Enter}');
      expect(callsOf(b, 'models.set')).toEqual([]);
    },
  );

  it.each(['http://127.0.0.1:11434/v1', 'http://localhost:8080/v1', 'http://[::1]:8000/v1', 'https://api.example.com/v1'])('%s 可以保存', async (url) => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');
    await setUrl(form, url);
    await userEvent.click(within(form).getByRole('button', { name: '保存这一档' }));
    await waitFor(() => expect(callsOf(b, 'models.set')).toHaveLength(1));
    expect((callsOf(b, 'models.set')[0] as { config: { base_url: string } }).config.base_url).toBe(url);
  });

  it('后端（Shell / Core）拒绝时，把错误代码和说明原样显示，说明当不可信文字', async () => {
    const b = mock();
    const bridge = rejecting(b, 'models.set', 'invalid_params', 'base_url rejected: <b>not loopback</b>\u2066');
    const { container } = renderWith(<SettingsPage overview={b.data.overview} />, bridge);
    const form = await screen.findByTestId('tier-form-triage');
    await userEvent.click(within(form).getByRole('button', { name: '保存这一档' }));
    const err = await within(form).findByTestId('backend-error');
    expect(within(err).getByTestId('backend-error-code')).toHaveTextContent('invalid_params');
    expect(within(err).getByTestId('backend-error-message').textContent).toBe('base_url rejected: <b>not loopback</b>⟦U+2066⟧');
    expect(container.querySelector('b')).toBeNull();
    expect(within(form).queryByText('已保存')).toBeNull();
  });
});
