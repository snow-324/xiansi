import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { emptyReviewer } from '../bridge/scenarios';
import { callsOf, fakeKey, mock, rejecting, renderWith } from '../test/helpers';
import { REVIEWER_INDEPENDENCE_NOTE, ReviewerSettings } from './ReviewerSettings';
import { SettingsPage } from './SettingsPage';

/** 审查模型表单里的控件。 */
function controls(form: HTMLElement) {
  return {
    baseUrl: within(form).getByTestId('reviewer-base-url') as HTMLInputElement,
    model: within(form).getByRole('textbox', { name: '审查模型名' }) as HTMLInputElement,
    timeout: within(form).getByRole('spinbutton', { name: '审查模型超时' }) as HTMLInputElement,
    save: within(form).getByRole('button', { name: '保存审查模型' }),
    radio: (name: string) => within(form).getByRole('radio', { name }),
    keyInput: () => within(form).queryByTestId('reviewer-key-input') as HTMLInputElement | null,
  };
}

/** 清空后原样输入（`[`、`{` 在 userEvent 里是特殊符号，写两遍才是字面字符）。 */
async function setText(input: HTMLInputElement, text: string) {
  await userEvent.clear(input);
  if (text) await userEvent.type(input, text.replace(/[[{]/g, '$&$&'));
}

describe('审查模型的读取和保存走 reviewer.get / reviewer.set', () => {
  it('打开就用 reviewer.get 读；保存用 reviewer.set 发一套完整的接口配置；不碰大脑的 models.*', async () => {
    const b = mock();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    expect(callsOf(b, 'reviewer.get')).toEqual([{}]);
    const c = controls(form);
    expect(c.baseUrl.value).toBe('https://reviewer.example.com/v1');
    expect(c.model.value).toBe('reviewer-mini');
    expect(within(form).getByTestId('reviewer-key-status')).toHaveTextContent('已加密保存在 Guard 里（不显示）');

    await setText(c.model, 'reviewer-large');
    await setText(c.timeout, '12');
    await userEvent.click(c.save);

    await waitFor(() => expect(callsOf(b, 'reviewer.set')).toHaveLength(1));
    expect(callsOf(b, 'reviewer.set')[0]).toEqual({
      mode: 'set',
      protocol: 'openai_compatible',
      base_url: 'https://reviewer.example.com/v1',
      model: 'reviewer-large',
      key_action: 'keep',
      input_price_per_million_cny: 1.25,
      output_price_per_million_cny: 2.5,
      timeout_seconds: 12,
      use_system_proxy: false,
    });
    await within(form).findByText('审查模型已保存');
    expect(b.data.reviewer.model).toBe('reviewer-large');
    expect(b.calls.filter((x) => x.method.startsWith('models.'))).toEqual([]);
  });

  it('设置页里审查模型是单独一块，写明它独立于大脑的模型、要单独填 Key；大脑的 models.get 结果里没有审查模型', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const section = await screen.findByTestId('reviewer-settings');
    expect(within(section).getByTestId('reviewer-independence-note')).toHaveTextContent(REVIEWER_INDEPENDENCE_NOTE);
    expect(REVIEWER_INDEPENDENCE_NOTE).toContain('审查模型独立于大脑的模型，要单独填 Key');
    await screen.findByTestId('tier-form-triage');
    expect(within(screen.getByTestId('model-settings')).queryByText(/审查模型（/)).toBeNull();
    const models = await b.call('models.get', {});
    expect(Object.keys(models)).toEqual(['tiers']);
  });

  it('大脑（Core）不在（安全模式）时，审查模型照样能配置：它走的是 Guard', async () => {
    const b = mock({ scenario: 'safe_mode' });
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    await setText(controls(form).model, 'reviewer-safe');
    await userEvent.click(controls(form).save);
    await within(form).findByText('审查模型已保存');
    expect(callsOf(b, 'reviewer.set')).toHaveLength(1);
  });
});

describe('审查模型的 Key：四选一，永不回显', () => {
  it('Key 是密码框；只随这一次 reviewer.set 发送；保存后立即清空；页面、模拟数据、reviewer.get 结果里都找不到', async () => {
    const KEY = fakeKey();
    const b = mock();
    const { container } = renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    const c = controls(form);
    // 已经存着 Key：默认「保留」，没有任何输入框或掩码值
    expect(c.keyInput()).toBeNull();

    await userEvent.click(c.radio('设置新 Key'));
    const input = c.keyInput()!;
    expect(input.type).toBe('password');
    expect(input.value).toBe('');
    await userEvent.type(input, KEY);
    await userEvent.click(c.save);

    await waitFor(() => expect(callsOf(b, 'reviewer.set')).toHaveLength(1));
    const sent = callsOf(b, 'reviewer.set')[0] as Record<string, unknown>;
    expect(sent).toMatchObject({ key_action: 'set', api_key: KEY });
    expect(sent).not.toHaveProperty('key_env_var');

    await within(form).findByText('审查模型已保存');
    expect(c.keyInput()).toBeNull();
    expect(container.innerHTML).not.toContain(KEY);
    expect(JSON.stringify(b.data)).not.toContain(KEY);
    const after = await b.call('reviewer.get', {});
    expect(JSON.stringify(after)).not.toContain(KEY);
    expect(Object.keys(after).filter((k) => /api_key|secret|encrypted/i.test(k))).toEqual([]);

    // 再切回「设置新 Key」：输入框是空的
    await userEvent.click(c.radio('设置新 Key'));
    expect(c.keyInput()!.value).toBe('');
  });

  it('保存失败时 Key 也会清空；后端的错误代码和说明原样显示，说明当不可信文字（HTML 不执行、双向控制符标出）', async () => {
    const KEY = fakeKey();
    const b = mock();
    const bridge = rejecting(b, 'reviewer.set', 'key_protect_failed', 'DPAPI 失败 <img src=x onerror="window.__pwned_reviewer=1">\u202E末尾');
    const { container } = renderWith(<ReviewerSettings />, bridge);
    const form = await screen.findByTestId('reviewer-form');
    const c = controls(form);
    await userEvent.click(c.radio('设置新 Key'));
    await userEvent.type(c.keyInput()!, KEY);
    await userEvent.click(c.save);

    const err = await within(form).findByTestId('backend-error');
    expect(callsOf(b, 'reviewer.set')).toHaveLength(1);
    expect(c.keyInput()!.value).toBe('');
    expect(container.innerHTML).not.toContain(KEY);
    expect(within(err).getByTestId('backend-error-code')).toHaveTextContent('key_protect_failed');
    const msg = within(err).getByTestId('backend-error-message');
    expect(msg.textContent).toBe('DPAPI 失败 <img src=x onerror="window.__pwned_reviewer=1">⟦U+202E⟧末尾');
    expect(msg.querySelector('[data-marker="bidi"]')).not.toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect((window as unknown as { __pwned_reviewer?: number }).__pwned_reviewer).toBeUndefined();
    expect(within(form).queryByText('审查模型已保存')).toBeNull();
  });

  it('Guard 没连上时保存失败，Key 同样清空，错误原样显示', async () => {
    const KEY = fakeKey();
    const b = mock();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    b.data.overview.connections.guard = false;
    const c = controls(form);
    await userEvent.click(c.radio('设置新 Key'));
    await userEvent.type(c.keyInput()!, KEY);
    await userEvent.click(c.save);
    const err = await within(form).findByTestId('backend-error');
    expect(within(err).getByTestId('backend-error-code')).toHaveTextContent('guard_unavailable');
    expect(within(err).getByTestId('backend-error-message')).toHaveTextContent('Guard 未连接');
    expect(c.keyInput()!.value).toBe('');
  });

  it('只写环境变量名：发 key_env_var，不发 api_key；之前敲进去的 Key 在换选项时就丢掉，不会被发出去', async () => {
    const KEY = fakeKey();
    const b = mock();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    const c = controls(form);
    await userEvent.click(c.radio('设置新 Key'));
    await userEvent.type(c.keyInput()!, KEY);
    await userEvent.click(c.radio('只写环境变量名'));
    const env = within(form).getByRole('textbox', { name: '审查模型 Key 环境变量名' });
    await userEvent.type(env, '9BAD');
    expect(c.save).toBeDisabled();
    await setText(env as HTMLInputElement, 'XIANSI_TEST_REVIEWER_KEY');
    await userEvent.click(c.save);
    await waitFor(() => expect(callsOf(b, 'reviewer.set')).toHaveLength(1));
    const sent = callsOf(b, 'reviewer.set')[0] as Record<string, unknown>;
    expect(sent).toMatchObject({ key_action: 'env', key_env_var: 'XIANSI_TEST_REVIEWER_KEY' });
    expect(sent).not.toHaveProperty('api_key');
    expect(JSON.stringify(sent)).not.toContain(KEY);
    expect(await within(form).findByTestId('reviewer-key-status')).toHaveTextContent('XIANSI_TEST_REVIEWER_KEY');
  });

  it('清除 Key：只发 key_action = clear', async () => {
    const b = mock();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    await userEvent.click(controls(form).radio('清除 Key'));
    await userEvent.click(controls(form).save);
    await waitFor(() => expect(callsOf(b, 'reviewer.set')).toHaveLength(1));
    const sent = callsOf(b, 'reviewer.set')[0] as Record<string, unknown>;
    expect(sent.key_action).toBe('clear');
    expect(sent).not.toHaveProperty('api_key');
    expect(sent).not.toHaveProperty('key_env_var');
    expect(await within(form).findByTestId('reviewer-key-status')).toHaveTextContent('没有 Key');
  });

  it('还没有 Key 时，「保留」和「清除」不能选，默认是「设置新 Key」，Key 为空时不能保存', async () => {
    const b = mock();
    b.data.reviewer = emptyReviewer();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    const c = controls(form);
    expect(within(form).getByTestId('reviewer-status')).toHaveTextContent('未配置');
    expect(c.radio('保留已存的 Key')).toBeDisabled();
    expect(c.radio('清除 Key')).toBeDisabled();
    expect(c.radio('设置新 Key')).toBeChecked();
    await setText(c.baseUrl, 'https://reviewer.example.com/v1');
    await setText(c.model, 'reviewer-mini');
    expect(c.save).toBeDisabled();
    await userEvent.type(c.keyInput()!, fakeKey());
    expect(c.save).toBeEnabled();
  });
});

describe('关闭审查模型', () => {
  it('要再确认一次；确认后只发 {mode: "off"}；关掉之后显示未配置', async () => {
    const b = mock();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    await userEvent.click(within(form).getByRole('button', { name: '关闭审查模型' }));
    expect(within(form).getByTestId('reviewer-off-confirm')).toBeInTheDocument();
    await userEvent.click(within(form).getByRole('button', { name: '取消' }));
    expect(callsOf(b, 'reviewer.set')).toEqual([]);

    await userEvent.click(within(form).getByRole('button', { name: '关闭审查模型' }));
    await userEvent.click(within(form).getByRole('button', { name: '确定关闭' }));
    await waitFor(() => expect(callsOf(b, 'reviewer.set')).toEqual([{ mode: 'off' }]));
    await within(form).findByText('审查模型已关闭');
    expect(within(form).getByTestId('reviewer-status')).toHaveTextContent('未配置');
    expect(within(form).getByRole('button', { name: '关闭审查模型' })).toBeDisabled();
    expect(b.data.overview.reviewer_configured).toBe(false);
  });
});

describe('Base URL 在前端就按规则校验（第 3 条）', () => {
  it.each([
    'http://api.example.com/v1',
    'http://192.168.1.10:8080/v1',
    'http://localhost.evil.example/v1',
    'http://127.0.0.1.evil.example/v1',
    'ftp://reviewer.example.com/',
    'file:///C:/Windows/System32',
  ])('%s：当场标红、不能保存，reviewer.set 一次都没发', async (url) => {
    const b = mock();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    const c = controls(form);
    await setText(c.baseUrl, url);
    expect(c.save).toBeDisabled();
    expect(within(form).getByText(/只允许|Key 会明文出网/)).toBeInTheDocument();
    await userEvent.type(c.baseUrl, '{Enter}');
    expect(callsOf(b, 'reviewer.set')).toEqual([]);
  });

  it('前端自己拦，不靠后端：http://127.0.0.2 模拟的 Guard 会收（Guard 放行 127.0.0.0/8），控制台照样拦下', async () => {
    const b = mock();
    // 直接调模拟 Guard：它接受 127.0.0.2（与 Guard 交接文档一致）
    await expect(
      b.call('reviewer.set', { mode: 'set', protocol: 'openai_compatible', base_url: 'http://127.0.0.2:8080/v1', model: 'm', key_action: 'keep' }),
    ).resolves.toMatchObject({ base_url: 'http://127.0.0.2:8080/v1' });
    b.calls.length = 0;
    b.data.reviewer.base_url = 'https://reviewer.example.com/v1';

    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    const c = controls(form);
    await setText(c.baseUrl, 'http://127.0.0.2:8080/v1');
    expect(c.save).toBeDisabled();
    expect(within(form).getByText(/Key 会明文出网/)).toBeInTheDocument();
    expect(callsOf(b, 'reviewer.set')).toEqual([]);
  });

  it.each(['http://127.0.0.1:11434/v1', 'http://localhost:8080/v1', 'http://[::1]:8000/v1', 'https://reviewer2.example.com/v1'])(
    '%s 可以保存',
    async (url) => {
      const b = mock();
      renderWith(<ReviewerSettings />, b);
      const form = await screen.findByTestId('reviewer-form');
      const c = controls(form);
      await setText(c.baseUrl, url);
      expect(c.save).toBeEnabled();
      await userEvent.click(c.save);
      await waitFor(() => expect(callsOf(b, 'reviewer.set')).toHaveLength(1));
      expect((callsOf(b, 'reviewer.set')[0] as { base_url: string }).base_url).toBe(url);
    },
  );

  it('超时只能是 1–20 的整数，单价 0–100000', async () => {
    const b = mock();
    renderWith(<ReviewerSettings />, b);
    const form = await screen.findByTestId('reviewer-form');
    const c = controls(form);
    for (const bad of ['0', '21', '2.5']) {
      await setText(c.timeout, bad);
      expect(c.save).toBeDisabled();
    }
    await setText(c.timeout, '20');
    expect(c.save).toBeEnabled();
    const price = within(form).getByRole('spinbutton', { name: '审查模型输入单价' }) as HTMLInputElement;
    await setText(price, '100001');
    expect(c.save).toBeDisabled();
    await setText(price, '3');
    expect(c.save).toBeEnabled();
  });
});

describe('后端错误原样显示', () => {
  it('旧 Shell 还没接上 reviewer.get 时（unknown_method），读取失败原样显示错误代码，不假装读到了配置', async () => {
    const b = mock();
    renderWith(<ReviewerSettings />, rejecting(b, 'reviewer.get', 'unknown_method', 'unknown_method'));
    const err = await screen.findByTestId('backend-error');
    expect(err).toHaveTextContent('读取失败');
    expect(within(err).getByTestId('backend-error-code')).toHaveTextContent('unknown_method');
    expect(within(err).queryByTestId('backend-error-message')).toBeNull();
    expect(within(err).getByTestId('backend-error-hint')).toHaveTextContent('Shell 不认识这个方法');
    expect(screen.queryByTestId('reviewer-form')).toBeNull();
  });
});
