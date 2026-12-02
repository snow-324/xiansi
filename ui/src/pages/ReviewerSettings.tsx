import { Button, Field, Input, makeStyles, Radio, RadioGroup, Select, Spinner, Switch, Text, tokens } from '@fluentui/react-components';
import { useEffect, useState } from 'react';
import {
  REVIEWER_PRICE_MAX,
  REVIEWER_TIMEOUT_MAX,
  REVIEWER_TIMEOUT_MIN,
  type ModelProtocol,
  type ReviewerConfig,
  type ReviewerKeyUpdate,
  type ReviewerSetParams,
} from '../bridge/contract';
import { rawError, type RawError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { BackendError } from '../components/BackendError';
import { KeyValues, Section } from '../components/Section';
import { checkBaseUrl } from '../validation/baseUrl';

const useStyles = makeStyles({
  row: { display: 'flex', gap: tokens.spacingHorizontalM, alignItems: 'flex-end', flexWrap: 'wrap' },
  narrow: { width: '140px' },
  wide: { minWidth: '320px', flexGrow: 1 },
  hint: { color: tokens.colorNeutralForeground3 },
  important: { fontWeight: tokens.fontWeightSemibold },
  err: { color: tokens.colorPaletteRedForeground1 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
  form: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS, maxWidth: '720px' },
});

/** 界面上必须写明的一句话（M4 收尾简报 A 部分）。 */
export const REVIEWER_INDEPENDENCE_NOTE = '审查模型独立于大脑的模型，要单独填 Key，这样大脑左右不了审查它的那个模型。';

type KeyAction = ReviewerKeyUpdate['key_action'];

interface ReviewerDraft {
  protocol: ModelProtocol;
  base_url: string;
  model: string;
  keyAction: KeyAction;
  /** 只在这个表单的内存里；点保存的那一刻就清空（无论成功失败），从不从 Shell 读回。 */
  keyValue: string;
  keyEnv: string;
  priceIn: string;
  priceOut: string;
  timeout: string;
  proxy: boolean;
}

function draftFrom(c: ReviewerConfig): ReviewerDraft {
  return {
    protocol: c.protocol ?? 'openai_compatible',
    base_url: c.base_url ?? '',
    model: c.model ?? '',
    keyAction: c.key_status === 'none' ? 'set' : 'keep',
    keyValue: '',
    keyEnv: c.key_env_var ?? '',
    priceIn: String(c.input_price_per_million_cny ?? 0),
    priceOut: String(c.output_price_per_million_cny ?? 0),
    timeout: String(c.timeout_seconds ?? REVIEWER_TIMEOUT_MAX),
    proxy: c.use_system_proxy ?? false,
  };
}

const ENV_VAR_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;

function parsePrice(v: string): number | null {
  if (v.trim() === '') return null;
  const n = Number(v);
  return Number.isFinite(n) && n >= 0 && n <= REVIEWER_PRICE_MAX ? n : null;
}

function parseTimeout(v: string): number | null {
  if (v.trim() === '') return null;
  const n = Number(v);
  return Number.isInteger(n) && n >= REVIEWER_TIMEOUT_MIN && n <= REVIEWER_TIMEOUT_MAX ? n : null;
}

function keyStatusText(c: ReviewerConfig): string {
  switch (c.key_status) {
    case 'stored':
      return '已加密保存在 Guard 里（不显示）';
    case 'env':
      return `从环境变量读取：${c.key_env_var ?? '（未知）'}${c.configured ? '' : '（这个变量现在没有设置或为空）'}`;
    default:
      return '没有 Key';
  }
}

/**
 * 审查模型（Guard 语义审查）：一套**独立的**接口配置，走 Guard 审批管道的 `reviewer.get` / `reviewer.set`，
 * 不经过大脑（Core），也不是从大脑的三档模型里挑一档（总方案第 21 节第 51 条）。
 */
export function ReviewerSettings() {
  const s = useStyles();
  const bridge = useBridge();
  const [config, setConfig] = useState<ReviewerConfig | null>(null);
  const [loadErr, setLoadErr] = useState<RawError | null>(null);

  useEffect(() => {
    bridge
      .call('reviewer.get', {})
      .then(setConfig)
      .catch((e: unknown) => setLoadErr(rawError(e)));
  }, [bridge]);

  return (
    <Section title="审查模型（Guard 语义审查）" testId="reviewer-settings">
      <Text className={s.important} data-testid="reviewer-independence-note">
        {REVIEWER_INDEPENDENCE_NOTE}
      </Text>
      <Text size={200} className={s.hint}>
        它只拦不放：没配置、关闭或者调用失败时照样出卡片，只是卡片上没有审查意见。Key 由 Guard 用 Windows DPAPI 加密保存，界面上永远不显示已保存的 Key。
      </Text>
      <BackendError error={loadErr} prefix="读取失败" />
      {!config && !loadErr && <Spinner size="tiny" />}
      {config && <ReviewerForm config={config} onSaved={setConfig} />}
    </Section>
  );
}

export function ReviewerForm({ config, onSaved }: { config: ReviewerConfig; onSaved: (c: ReviewerConfig) => void }) {
  const s = useStyles();
  const bridge = useBridge();
  const [d, setD] = useState<ReviewerDraft>(() => draftFrom(config));
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<RawError | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const [confirmOff, setConfirmOff] = useState(false);
  const hasKey = config.key_status !== 'none';
  /** Guard 那边什么都没存（没有 `reviewer.json`）：没有可关闭的。 */
  const nothingSaved = !config.configured && config.key_status === 'none' && config.base_url === null;

  const set = <K extends keyof ReviewerDraft>(k: K, v: ReviewerDraft[K]) => {
    // 换成别的 Key 处理方式时，已经敲进去的 Key 立即丢掉（不藏在看不见的状态里）
    setD((x) => ({ ...x, [k]: v, ...(k === 'keyAction' && v !== 'set' ? { keyValue: '' } : {}) }));
    setSaved(null);
  };

  const url = checkBaseUrl(d.base_url);
  const model = d.model.trim();
  const modelOk = model.length > 0 && model.length <= 256 && !/[\u0000-\u001f\u007f]/.test(model);
  const priceIn = parsePrice(d.priceIn);
  const priceOut = parsePrice(d.priceOut);
  const timeout = parseTimeout(d.timeout);
  const keyOk =
    d.keyAction === 'set'
      ? d.keyValue.trim().length > 0 && d.keyValue.length <= 4096 && !/[\r\n\0]/.test(d.keyValue)
      : d.keyAction === 'env'
        ? ENV_VAR_RE.test(d.keyEnv)
        : d.keyAction === 'keep'
          ? hasKey
          : true;
  const valid = url.ok && modelOk && priceIn !== null && priceOut !== null && timeout !== null && keyOk;

  const save = async () => {
    const keyValue = d.keyValue;
    // 无论成功与否，Key 都立即从表单里清掉（不留在界面状态里）
    setD((x) => ({ ...x, keyValue: '' }));
    setSaved(null);
    // 前端再拦一次：按钮被绕过（比如回车）也发不出去
    if (!valid || !url.ok || priceIn === null || priceOut === null || timeout === null) return;
    const key: ReviewerKeyUpdate =
      d.keyAction === 'set'
        ? { key_action: 'set', api_key: keyValue }
        : d.keyAction === 'env'
          ? { key_action: 'env', key_env_var: d.keyEnv }
          : { key_action: d.keyAction };
    const params: ReviewerSetParams = {
      mode: 'set',
      protocol: d.protocol,
      base_url: url.value,
      model,
      ...key,
      input_price_per_million_cny: priceIn,
      output_price_per_million_cny: priceOut,
      timeout_seconds: timeout,
      use_system_proxy: d.proxy,
    };
    await submit(params, '审查模型已保存');
  };

  const turnOff = () => {
    setConfirmOff(false);
    setD((x) => ({ ...x, keyValue: '' }));
    return submit({ mode: 'off' }, '审查模型已关闭');
  };

  const submit = async (params: ReviewerSetParams, okText: string) => {
    setBusy(true);
    setErr(null);
    try {
      const r = await bridge.call('reviewer.set', params);
      onSaved(r);
      setD(draftFrom(r));
      setSaved(okText);
    } catch (e) {
      setErr(rawError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className={s.form} data-testid="reviewer-form">
      <KeyValues
        items={[
          ['现状', <span data-testid="reviewer-status">{config.configured ? '已配置，正在使用' : '未配置（照样出卡片，只是没有审查意见）'}</span>],
          ['Key 现状', <span data-testid="reviewer-key-status">{keyStatusText(config)}</span>],
        ]}
      />
      <div className={s.row}>
        <Field label="协议">
          <Select value={d.protocol} onChange={(_, v) => set('protocol', v.value as ModelProtocol)} aria-label="审查模型协议">
            <option value="openai_compatible">OpenAI 兼容</option>
            <option value="anthropic">Anthropic</option>
          </Select>
        </Field>
        <Field
          label="Base URL"
          className={s.wide}
          validationState={d.base_url && !url.ok ? 'error' : 'none'}
          validationMessage={d.base_url && !url.ok ? url.message : '只允许 https://；本机回环地址（127.0.0.1、[::1]、localhost）可以用 http://'}
        >
          <Input
            value={d.base_url}
            onChange={(_, v) => set('base_url', v.value)}
            placeholder="https://api.example.com/v1"
            aria-label="审查模型 Base URL"
            data-testid="reviewer-base-url"
          />
        </Field>
        <Field label="模型名">
          <Input value={d.model} onChange={(_, v) => set('model', v.value)} aria-label="审查模型名" />
        </Field>
      </div>
      <RadioGroup layout="horizontal" value={d.keyAction} onChange={(_, v) => set('keyAction', v.value as KeyAction)} aria-label="审查模型 Key 的处理方式">
        <Radio value="set" label="设置新 Key" />
        <Radio value="env" label="只写环境变量名" />
        <Radio value="keep" label="保留已存的 Key" disabled={!hasKey} />
        <Radio value="clear" label="清除 Key" disabled={!hasKey} />
      </RadioGroup>
      {d.keyAction === 'set' && (
        <Field label="新 Key（只发送一次，Guard 加密保存后不再显示）">
          <Input
            type="password"
            autoComplete="new-password"
            spellCheck={false}
            value={d.keyValue}
            onChange={(_, v) => set('keyValue', v.value)}
            aria-label="审查模型新 Key"
            data-testid="reviewer-key-input"
          />
        </Field>
      )}
      {d.keyAction === 'env' && (
        <Field
          label="环境变量名（只填名字；Guard 不会自己去找别的变量）"
          validationState={d.keyEnv && !ENV_VAR_RE.test(d.keyEnv) ? 'error' : 'none'}
          validationMessage={d.keyEnv && !ENV_VAR_RE.test(d.keyEnv) ? '字母或下划线开头，只含字母、数字、下划线，最多 128 个字符' : undefined}
        >
          <Input value={d.keyEnv} onChange={(_, v) => set('keyEnv', v.value)} placeholder="XIANSI_REVIEWER_KEY" aria-label="审查模型 Key 环境变量名" />
        </Field>
      )}
      <div className={s.row}>
        <Field label="输入单价（元 / 百万 token）" validationState={priceIn === null ? 'error' : 'none'} validationMessage={priceIn === null ? `0–${REVIEWER_PRICE_MAX}` : undefined}>
          <Input className={s.narrow} type="number" min={0} step={0.1} value={d.priceIn} onChange={(_, v) => set('priceIn', v.value)} aria-label="审查模型输入单价" />
        </Field>
        <Field label="输出单价（元 / 百万 token）" validationState={priceOut === null ? 'error' : 'none'} validationMessage={priceOut === null ? `0–${REVIEWER_PRICE_MAX}` : undefined}>
          <Input className={s.narrow} type="number" min={0} step={0.1} value={d.priceOut} onChange={(_, v) => set('priceOut', v.value)} aria-label="审查模型输出单价" />
        </Field>
        <Field
          label="超时（秒）"
          validationState={timeout === null ? 'error' : 'none'}
          validationMessage={timeout === null ? `${REVIEWER_TIMEOUT_MIN}–${REVIEWER_TIMEOUT_MAX} 的整数` : undefined}
        >
          <Input
            className={s.narrow}
            type="number"
            min={REVIEWER_TIMEOUT_MIN}
            max={REVIEWER_TIMEOUT_MAX}
            step={1}
            value={d.timeout}
            onChange={(_, v) => set('timeout', v.value)}
            aria-label="审查模型超时"
          />
        </Field>
        <Switch checked={d.proxy} onChange={(_, v) => set('proxy', v.checked)} label="走系统代理" />
      </div>
      <div className={s.row}>
        <Button appearance="primary" disabled={!valid || busy} onClick={() => void save()}>
          保存审查模型
        </Button>
        {!confirmOff && (
          <Button disabled={busy || nothingSaved} onClick={() => setConfirmOff(true)}>
            关闭审查模型
          </Button>
        )}
        {saved && !err && (
          <Text className={s.ok} role="status">
            {saved}
          </Text>
        )}
      </div>
      {confirmOff && (
        <div className={s.row} data-testid="reviewer-off-confirm">
          <Text className={s.err}>关闭后 Guard 删除审查模型的整套配置（包括已保存的 Key），卡片上不再有审查意见。确定关闭？</Text>
          <Button appearance="primary" disabled={busy} onClick={() => void turnOff()}>
            确定关闭
          </Button>
          <Button onClick={() => setConfirmOff(false)}>取消</Button>
        </div>
      )}
      <BackendError error={err} />
    </div>
  );
}
