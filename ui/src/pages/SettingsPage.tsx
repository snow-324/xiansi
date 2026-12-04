import {
  Button,
  Field,
  Input,
  makeStyles,
  Radio,
  RadioGroup,
  Select,
  Spinner,
  Switch,
  Tab,
  TabList,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useEffect, useState } from 'react';
import type {
  ModelKeyUpdate,
  ModelProtocol,
  ModelSettings,
  ModelTierConfig,
  ModelTierName,
  Overview,
  SpendLimits,
  SpendThresholdName,
} from '../bridge/contract';
import { rawError, type RawError } from '../bridge/client';
import { useAction, useBridge } from '../bridge/react';
import { BackendError } from '../components/BackendError';
import { KeyValues, Section } from '../components/Section';
import { formatTime, THRESHOLD_LABELS, TIER_LABELS, yuan } from '../format';
import { UntrustedText } from '../text/UntrustedText';
import { checkBaseUrl } from '../validation/baseUrl';
import { AutoRulesSettings } from './AutoRulesSettings';
import { GamesSettings } from './GamesSettings';
import { NetProxyRulesSettings } from './NetProxyRulesSettings';
import { ReviewerSettings } from './ReviewerSettings';
import { WitnessAndProxySettings } from './WitnessAndProxySettings';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  row: { display: 'flex', gap: tokens.spacingHorizontalM, alignItems: 'flex-end', flexWrap: 'wrap' },
  narrow: { width: '140px' },
  wide: { minWidth: '320px', flexGrow: 1 },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
  form: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS, maxWidth: '720px' },
});

export function SettingsPage({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  return (
    <div className={s.col}>
      <SpendSettings overview={overview} />
      <ModelSettingsSection />
      <ReviewerSettings />
      <WitnessAndProxySettings />
      <NetProxyRulesSettings />
      <GamesSettings />
      <AutoRulesSettings />
      {overview && <GuardSettings preQuarantine={overview.pre_quarantine} />}
    </div>
  );
}

// ============================================================================ 花费

const NAMES: SpendThresholdName[] = ['daily', 'monthly', 'hourly'];

function SpendSettings({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const limits = overview?.spend.limits;
  const [draft, setDraft] = useState<Record<SpendThresholdName, string>>({ daily: '', monthly: '', hourly: '' });
  const [saved, setSaved] = useState<string | null>(null);

  useEffect(() => {
    if (limits) setDraft({ daily: String(limits.daily.limit_cny), monthly: String(limits.monthly.limit_cny), hourly: String(limits.hourly.limit_cny) });
  }, [limits?.daily.limit_cny, limits?.monthly.limit_cny, limits?.hourly.limit_cny]);

  if (!overview || !limits) return <Spinner label="正在读取花费…" />;

  const apply = async (next: SpendLimits, what: string) => {
    const r = await act.run(() => bridge.call('spend.set_limits', { limits: next }));
    if (r) setSaved(`${what}，已生效`);
  };
  const parse = (v: string) => {
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 && n <= 100_000 ? Math.round(n * 100) / 100 : null;
  };

  return (
    <Section title="花费上限" testId="spend-settings">
      <Text size={200} className={s.hint}>
        三道阈值都可以单独关闭，改了立即生效。触顶后暂停自主唤醒并提醒你；你的指令照常执行，同样计费。
      </Text>
      {NAMES.map((n) => {
        const t = limits[n];
        const v = parse(draft[n]);
        const dirty = v !== null && v !== t.limit_cny;
        return (
          <div key={n} className={s.row} data-testid={`threshold-${n}`}>
            <Switch
              checked={t.enabled}
              label={THRESHOLD_LABELS[n]}
              disabled={act.busy}
              onChange={(_, d) => void apply({ ...limits, [n]: { ...t, enabled: d.checked } }, `${THRESHOLD_LABELS[n]}${d.checked ? '已打开' : '已关闭'}`)}
            />
            <Field label="上限（元）" validationState={v === null ? 'error' : 'none'} validationMessage={v === null ? '0–100000' : undefined}>
              <Input
                className={s.narrow}
                type="number"
                min={0}
                step={0.5}
                value={draft[n]}
                disabled={!t.enabled}
                onChange={(_, d) => setDraft((x) => ({ ...x, [n]: d.value }))}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' && dirty && v !== null) void apply({ ...limits, [n]: { ...t, limit_cny: v } }, `${THRESHOLD_LABELS[n]}改为 ${yuan(v)}`);
                }}
                aria-label={`${THRESHOLD_LABELS[n]}金额`}
              />
            </Field>
            <Button disabled={!dirty || act.busy || !t.enabled} onClick={() => v !== null && void apply({ ...limits, [n]: { ...t, limit_cny: v } }, `${THRESHOLD_LABELS[n]}改为 ${yuan(v)}`)}>
              应用
            </Button>
            {overview.spend.capped.includes(n) && <Text className={s.err}>已触顶</Text>}
          </div>
        );
      })}
      {act.error && (
        <Text className={s.err} role="alert">
          {act.error}
        </Text>
      )}
      {saved && !act.error && (
        <Text className={s.ok} role="status">
          {saved}
        </Text>
      )}
      <OverrideControl overview={overview} />
    </Section>
  );
}

function OverrideControl({ overview }: { overview: Overview }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const [mode, setMode] = useState<'hours' | 'amount'>('hours');
  const [hours, setHours] = useState('2');
  const [amount, setAmount] = useState('2');
  const [reason, setReason] = useState('');
  const ov = overview.spend.override;

  if (ov) {
    return (
      <div className={s.form}>
        <Text>
          临时放行中：<UntrustedText text={ov.reason} />
          {ov.expires_at && `，到 ${formatTime(ov.expires_at)}`}
          {ov.extra_cny !== null && `，额外 ${yuan(ov.extra_cny)}`}
        </Text>
        <div>
          <Button onClick={() => void act.run(() => bridge.call('spend.revoke_override', {}))} disabled={act.busy}>
            提前结束临时放行
          </Button>
        </div>
        {act.error && <Text className={s.err}>{act.error}</Text>}
      </div>
    );
  }
  if (overview.spend.capped.length === 0) return null;

  const h = Number(hours);
  const a = Number(amount);
  const valid = reason.trim().length > 0 && (mode === 'hours' ? Number.isFinite(h) && h > 0 && h <= 72 : Number.isFinite(a) && a > 0 && a <= 1000);
  return (
    <div className={s.form} data-testid="override-form">
      <Text weight="semibold">已触顶：临时放行</Text>
      <Text size={200} className={s.hint}>
        放行期间自主唤醒继续，花费照常记账。也可以直接调高上面的上限。
      </Text>
      <RadioGroup layout="horizontal" value={mode} onChange={(_, d) => setMode(d.value as 'hours' | 'amount')}>
        <Radio value="hours" label="放行一段时间" />
        <Radio value="amount" label="再放行一笔金额" />
      </RadioGroup>
      <div className={s.row}>
        {mode === 'hours' ? (
          <Field label="小时">
            <Input className={s.narrow} type="number" min={1} max={72} value={hours} onChange={(_, d) => setHours(d.value)} />
          </Field>
        ) : (
          <Field label="额外金额（元）">
            <Input className={s.narrow} type="number" min={0.5} step={0.5} value={amount} onChange={(_, d) => setAmount(d.value)} />
          </Field>
        )}
        <Field label="理由（记进账本）" required>
          <Input className={s.wide} value={reason} onChange={(_, d) => setReason(d.value.slice(0, 200))} placeholder="例如：今天要它把笔记整理完" />
        </Field>
        <Button
          appearance="primary"
          disabled={!valid || act.busy}
          onClick={() =>
            void act.run(() =>
              bridge.call('spend.grant_override', mode === 'hours' ? { reason: reason.trim(), hours: h } : { reason: reason.trim(), extra_cny: a }),
            )
          }
        >
          临时放行
        </Button>
      </div>
      {act.error && <Text className={s.err}>{act.error}</Text>}
    </div>
  );
}

// ============================================================================ 模型接口

const TIERS: ModelTierName[] = ['triage', 'main', 'deep'];

function ModelSettingsSection() {
  const s = useStyles();
  const bridge = useBridge();
  const [models, setModels] = useState<ModelSettings | null>(null);
  const [err, setErr] = useState<RawError | null>(null);
  const [tier, setTier] = useState<ModelTierName>('triage');

  useEffect(() => {
    bridge
      .call('models.get', {})
      .then(setModels)
      .catch((e: unknown) => setErr(rawError(e)));
  }, [bridge]);

  return (
    <Section title="大脑的模型接口" testId="model-settings">
      <Text size={200} className={s.hint}>
        大脑（Core）用的三档模型。首次启动全部为空，没配置时只运行规则引擎。只填一档时，其他档位共用它。Key 用 Windows DPAPI 加密保存，界面上永远不显示已保存的 Key。审查模型不在这里，见下面单独一块。
      </Text>
      <BackendError error={err} prefix="读取失败" />
      {!models && !err && <Spinner size="tiny" />}
      {models && (
        <>
          <TabList size="small" selectedValue={tier} onTabSelect={(_, d) => setTier(d.value as ModelTierName)}>
            {TIERS.map((t) => (
              <Tab key={t} value={t}>
                {TIER_LABELS[t]}
                {models.tiers[t] ? '' : '（未填）'}
              </Tab>
            ))}
          </TabList>
          <TierForm key={tier} tier={tier} config={models.tiers[tier]} onSaved={setModels} />
        </>
      )}
    </Section>
  );
}

interface TierDraft {
  protocol: ModelProtocol;
  base_url: string;
  model: string;
  keyAction: ModelKeyUpdate['action'];
  /** 只在这个表单的内存里，保存后立即清空；从不从 Shell 读回。 */
  keyValue: string;
  keyEnv: string;
  priceIn: string;
  priceOut: string;
  proxy: boolean;
}

function draftFrom(c: ModelTierConfig | null): TierDraft {
  return {
    protocol: c?.protocol ?? 'openai_compatible',
    base_url: c?.base_url ?? '',
    model: c?.model ?? '',
    keyAction: c ? 'keep' : 'set',
    keyValue: '',
    keyEnv: c?.key_env_var ?? '',
    priceIn: String(c?.price.input_per_mtok_cny ?? 0),
    priceOut: String(c?.price.output_per_mtok_cny ?? 0),
    proxy: c?.use_system_proxy ?? false,
  };
}

const KEY_STATUS: Record<ModelTierConfig['key_status'], string> = {
  none: '没有填 Key',
  stored: '已加密保存（不显示）',
  env: '从环境变量读取',
};

export function TierForm({ tier, config, onSaved }: { tier: ModelTierName; config: ModelTierConfig | null; onSaved: (m: ModelSettings) => void }) {
  const s = useStyles();
  const bridge = useBridge();
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<RawError | null>(null);
  const [d, setD] = useState<TierDraft>(() => draftFrom(config));
  const [saved, setSaved] = useState(false);
  const set = <K extends keyof TierDraft>(k: K, v: TierDraft[K]) => {
    // 换成别的 Key 处理方式时，已经敲进去的 Key 立即丢掉（不藏在看不见的状态里）
    setD((x) => ({ ...x, [k]: v, ...(k === 'keyAction' && v !== 'set' ? { keyValue: '' } : {}) }));
    setSaved(false);
  };

  const priceIn = Number(d.priceIn);
  const priceOut = Number(d.priceOut);
  // 第 3 条：只允许 https，http 只允许本机回环（控制台这一处自己查，Shell 和 Core 另外各查一遍）
  const url = checkBaseUrl(d.base_url);
  const keyOk = d.keyAction === 'set' ? d.keyValue.length > 0 : d.keyAction === 'env' ? /^[A-Za-z_][A-Za-z0-9_]*$/.test(d.keyEnv) : true;
  const valid = url.ok && d.model.trim().length > 0 && priceIn >= 0 && priceOut >= 0 && keyOk;

  const run = async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setErr(null);
    try {
      return await fn();
    } catch (e) {
      setErr(rawError(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  };

  const save = async () => {
    const key: ModelKeyUpdate =
      d.keyAction === 'set' ? { action: 'set', value: d.keyValue } : d.keyAction === 'env' ? { action: 'env', env_var: d.keyEnv } : { action: d.keyAction };
    // 无论成功与否，Key 都立即从表单里清掉（不留在界面状态里）
    setD((x) => ({ ...x, keyValue: '' }));
    if (!valid || !url.ok) return; // 前端再拦一次
    const r = await run(() =>
      bridge.call('models.set', {
        tier,
        config: {
          protocol: d.protocol,
          base_url: url.value,
          model: d.model.trim(),
          key,
          price: { input_per_mtok_cny: priceIn, output_per_mtok_cny: priceOut },
          use_system_proxy: d.proxy,
        },
      }),
    );
    if (r) {
      onSaved(r);
      setD(draftFrom(r.tiers[tier]));
      setSaved(true);
    }
  };

  const clear = async () => {
    const r = await run(() => bridge.call('models.set', { tier, config: null }));
    if (r) {
      onSaved(r);
      setD(draftFrom(null));
    }
  };

  return (
    <div className={s.form} data-testid={`tier-form-${tier}`}>
      <div className={s.row}>
        <Field label="协议">
          <Select value={d.protocol} onChange={(_, v) => set('protocol', v.value as ModelProtocol)}>
            <option value="openai_compatible">OpenAI 兼容</option>
            <option value="anthropic">Anthropic</option>
          </Select>
        </Field>
        <Field
          label="Base URL"
          className={s.wide}
          validationState={d.base_url && !url.ok ? 'error' : 'none'}
          validationMessage={d.base_url && !url.ok ? url.message : undefined}
        >
          <Input value={d.base_url} onChange={(_, v) => set('base_url', v.value)} placeholder="https://api.example.com/v1" aria-label={`${TIER_LABELS[tier]} Base URL`} />
        </Field>
        <Field label="模型名">
          <Input value={d.model} onChange={(_, v) => set('model', v.value)} />
        </Field>
      </div>
      <KeyValues items={[['Key 现状', <span data-testid="key-status">{config ? KEY_STATUS[config.key_status] : '（这一档还没填）'}{config?.key_status === 'env' && config.key_env_var ? `：${config.key_env_var}` : ''}</span>]]} />
      <RadioGroup layout="horizontal" value={d.keyAction} onChange={(_, v) => set('keyAction', v.value as ModelKeyUpdate['action'])} aria-label="Key 的处理方式">
        {config && <Radio value="keep" label="保留现有 Key" />}
        <Radio value="set" label="填写新 Key" />
        <Radio value="env" label="用环境变量" />
        {config && <Radio value="clear" label="清除 Key" />}
      </RadioGroup>
      {d.keyAction === 'set' && (
        <Field label="新 Key（只发送一次，加密保存后不再显示）">
          <Input
            type="password"
            autoComplete="new-password"
            spellCheck={false}
            value={d.keyValue}
            onChange={(_, v) => set('keyValue', v.value)}
            aria-label="新 Key"
            data-testid="key-input"
          />
        </Field>
      )}
      {d.keyAction === 'env' && (
        <Field label="环境变量名（只填名字；闲思不会自己去找别的变量）">
          <Input value={d.keyEnv} onChange={(_, v) => set('keyEnv', v.value)} placeholder="MY_LLM_KEY" />
        </Field>
      )}
      <div className={s.row}>
        <Field label="输入单价（元 / 百万 token）">
          <Input className={s.narrow} type="number" min={0} step={0.1} value={d.priceIn} onChange={(_, v) => set('priceIn', v.value)} />
        </Field>
        <Field label="输出单价（元 / 百万 token）">
          <Input className={s.narrow} type="number" min={0} step={0.1} value={d.priceOut} onChange={(_, v) => set('priceOut', v.value)} />
        </Field>
        <Switch checked={d.proxy} onChange={(_, v) => set('proxy', v.checked)} label="走系统代理" />
      </div>
      <div className={s.row}>
        <Button appearance="primary" disabled={!valid || busy} onClick={() => void save()}>
          保存这一档
        </Button>
        {config && (
          <Button disabled={busy} onClick={() => void clear()}>
            清空这一档
          </Button>
        )}
        {saved && <Text className={s.ok}>已保存</Text>}
      </div>
      <BackendError error={err} />
    </div>
  );
}

// ============================================================================ Guard 设置

function GuardSettings({ preQuarantine }: { preQuarantine: boolean }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  return (
    <Section title="删除">
      <Switch
        checked={preQuarantine}
        disabled={act.busy}
        onChange={(_, d) => void act.run(() => bridge.call('settings.set_pre_quarantine', { enabled: d.checked }))}
        label="预隔离：申请删除时先把文件移进同一个盘的隔离区，确认前随时可以放回"
      />
      {act.error && <Text className={s.err}>{act.error}</Text>}
    </Section>
  );
}
