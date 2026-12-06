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

describe('模型配置升级：获取模型列表、思考强度与可选单价', () => {
  it('点击「获取模型列表」调用 models.fetch，支持下拉选择并保留手填兜底', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');

    await userEvent.click(within(form).getByTestId('fetch-models-btn'));
    await waitFor(() => expect(callsOf(b, 'models.fetch')).toHaveLength(1));
    expect(callsOf(b, 'models.fetch')[0]).toEqual({
      protocol: 'openai_compatible',
      base_url: 'https://api.deepseek.com/v1',
      tier: 'triage',
      use_system_proxy: true,
    });

    const select = await within(form).findByTestId('fetched-models-select');
    await userEvent.selectOptions(select, 'deepseek-reasoner');
    const modelInput = within(form).getByTestId('model-name-input') as HTMLInputElement;
    expect(modelInput.value).toBe('deepseek-reasoner');

    // 手填兜底：覆盖为任意自定义模型 ID
    await userEvent.clear(modelInput);
    await userEvent.type(modelInput, 'custom-local-model-v2');
    expect(modelInput.value).toBe('custom-local-model-v2');
  });

  it('models.fetch 返回失败时，把错误文案按 UntrustedText 纯文本展示，不执行 HTML', async () => {
    const b = mock();
    const origCall = b.call.bind(b);
    b.call = (async (method: string, params: unknown) => {
      if (method === 'models.fetch') {
        return { ok: false, models: [], error: 'upstream 401 <img src=x onerror=alert(1)>\u202E' };
      }
      return origCall(method as never, params as never);
    }) as typeof b.call;

    const { container } = renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');
    await userEvent.click(within(form).getByTestId('fetch-models-btn'));

    const err = await within(form).findByTestId('fetch-models-error');
    expect(err).toHaveTextContent('upstream 401 <img src=x onerror=alert(1)>⟦U+202E⟧');
    expect(container.querySelector('img')).toBeNull();
  });

  it('支持配置思考强度、缓存命中输入单价与思考输出单价并随 models.set 提交', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');

    const effort = within(form).getByTestId('thinking-effort-select');
    await userEvent.selectOptions(effort, 'high');

    const cachedIn = within(form).getByTestId('price-cached-in');
    await userEvent.clear(cachedIn);
    await userEvent.type(cachedIn, '0.25');

    const reasoningOut = within(form).getByTestId('price-reasoning-out');
    await userEvent.clear(reasoningOut);
    await userEvent.type(reasoningOut, '16');

    await userEvent.click(within(form).getByRole('button', { name: '保存这一档' }));
    await waitFor(() => expect(callsOf(b, 'models.set')).toHaveLength(1));

    const sent = callsOf(b, 'models.set')[0] as {
      tier: string;
      config: {
        thinking_effort?: string;
        price: {
          input_per_mtok_cny: number;
          output_per_mtok_cny: number;
          cached_input_per_mtok_cny?: number | null;
          reasoning_output_per_mtok_cny?: number | null;
        };
      };
    };
    expect(sent.config.thinking_effort).toBe('high');
    expect(sent.config.price.cached_input_per_mtok_cny).toBe(0.25);
    expect(sent.config.price.reasoning_output_per_mtok_cny).toBe(16);
    await within(form).findByText('已保存');
  });

  it('拉取模型后下拉选择自动回填单价并标注来源，手动修改后更新为手动修改', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');

    await userEvent.click(within(form).getByTestId('fetch-models-btn'));
    const select = await within(form).findByTestId('fetched-models-select');
    await userEvent.selectOptions(select, 'deepseek-reasoner');

    expect((within(form).getByRole('spinbutton', { name: '输入单价' }) as HTMLInputElement).value).toBe('2');
    expect((within(form).getByRole('spinbutton', { name: '输出单价' }) as HTMLInputElement).value).toBe('3');
    expect((within(form).getByTestId('price-cached-in') as HTMLInputElement).value).toBe('0.2');
    expect((within(form).getByTestId('price-reasoning-out') as HTMLInputElement).value).toBe('3');
    expect(within(form).getByTestId('price-source-badge')).toHaveTextContent('内置参考价');

    // 手动覆盖修改
    const inInput = within(form).getByRole('spinbutton', { name: '输入单价' });
    await userEvent.clear(inInput);
    await userEvent.type(inInput, '4.5');
    expect(within(form).getByTestId('price-source-badge')).toHaveTextContent('手动修改');
  });

  it('开启分时优惠计费后随 models.set 提交北京时间区间与折扣系数', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');

    await userEvent.click(within(form).getByTestId('tod-discount-switch'));
    expect(within(form).getByTestId('tod-discount-fields')).toBeInTheDocument();

    await userEvent.click(within(form).getByRole('button', { name: '保存这一档' }));
    await waitFor(() => expect(callsOf(b, 'models.set')).toHaveLength(1));
    const sent = callsOf(b, 'models.set')[0] as {
      config: {
        time_of_day_discount?: {
          enabled: boolean;
          off_peak_start_bjt: string;
          off_peak_end_bjt: string;
          off_peak_multiplier: number;
          peak_multiplier: number;
        };
      };
    };
    expect(sent.config.time_of_day_discount).toEqual({
      enabled: true,
      off_peak_start_bjt: '00:30',
      off_peak_end_bjt: '08:30',
      off_peak_multiplier: 0.5,
      peak_multiplier: 1,
    });
  });

  it('点击「查询网关余额」展示实测余额；不支持的网关优雅提示不报错', async () => {
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);
    const form = await screen.findByTestId('tier-form-triage');

    // 默认 DeepSeek 端点：返回余额
    await userEvent.click(within(form).getByTestId('check-balance-btn'));
    expect(await within(form).findByTestId('gateway-balance-value')).toHaveTextContent('¥42.68');

    // 切换到不支持余额接口的网关：优雅提示，不弹红框报错
    const urlInput = within(form).getByRole('textbox', { name: `${TIER_LABELS.triage} Base URL` });
    await userEvent.clear(urlInput);
    await userEvent.type(urlInput, 'https://api.example.com/v1');
    await userEvent.click(within(form).getByTestId('check-balance-btn'));
    expect(await within(form).findByTestId('gateway-balance-unsupported')).toHaveTextContent('该网关未提供余额接口');
  });

  it('提供「思考过程机器翻译（Google）」开关与隐私说明，并持久化到 localStorage', async () => {
    window.localStorage.removeItem('xiansi.reasoningAutoTranslate');
    const b = mock();
    renderWith(<SettingsPage overview={b.data.overview} />, b);

    const sw = await screen.findByTestId('reasoning-translate-switch');
    expect(sw).toBeChecked();
    expect(screen.getByTestId('reasoning-translate-privacy-note')).toHaveTextContent('Google 翻译');

    await userEvent.click(sw);
    expect(sw).not.toBeChecked();
    expect(window.localStorage.getItem('xiansi.reasoningAutoTranslate')).toBe('false');

    await userEvent.click(sw);
    expect(sw).toBeChecked();
    expect(window.localStorage.getItem('xiansi.reasoningAutoTranslate')).toBe('true');
  });
});

