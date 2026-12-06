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
  ModelPrice,
  ModelPricingSuggestion,
  ModelProtocol,
  ModelsBalanceResult,
  ModelSettings,
  ModelTierConfig,
  ModelTierName,
  Overview,
  SpendLimits,
  SpendThresholdName,
  ThinkingEffort,
  TimeOfDayDiscountConfig,
} from '../bridge/contract';
import { rawError, type RawError } from '../bridge/client';
import { useAction, useBridge } from '../bridge/react';
import { BackendError } from '../components/BackendError';
import { KeyValues, Section } from '../components/Section';
import { formatTime, THINKING_EFFORT_LABELS, THRESHOLD_LABELS, TIER_LABELS, yuan } from '../format';
import { UntrustedText } from '../text/UntrustedText';
import { useReasoningAutoTranslate } from '../preferences';
import { checkBaseUrl } from '../validation/baseUrl';
import { AutoRulesSettings } from './AutoRulesSettings';
import { GamesSettings } from './GamesSettings';
import { NetProxyRulesSettings } from './NetProxyRulesSettings';
import { ReviewerSettings } from './ReviewerSettings';
import { WitnessAndProxySettings } from './WitnessAndProxySettings';

const JUMP_ITEMS = [
  { id: 'sec-models', label: '模型接口' },
  { id: 'sec-spend', label: '花费上限' },
  { id: 'sec-reviewer', label: '安全审查' },
  { id: 'sec-network', label: '见证与代理' },
  { id: 'sec-automation', label: '游戏与规则' },
  { id: 'sec-delete', label: '删除设置' },
] as const;

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: '28px' },
  jumpNav: {
    position: 'sticky',
    top: 0,
    zIndex: 5,
    display: 'flex',
    alignItems: 'center',
    gap: '4px',
    flexWrap: 'wrap',
    padding: '6px 0 8px 0',
    backgroundColor: tokens.colorNeutralBackground2,
  },
  jumpLabel: {
    fontSize: '12px',
    color: tokens.colorNeutralForeground3,
    marginRight: '6px',
  },
  jumpBtn: {
    borderRadius: '8px',
    fontSize: '12px',
  },
  anchorGroup: {
    display: 'flex',
    flexDirection: 'column',
    gap: '24px',
    scrollMarginTop: '56px',
  },
  row: { display: 'flex', gap: tokens.spacingHorizontalM, alignItems: 'flex-end', flexWrap: 'wrap' },
  narrow: { width: '148px', fontVariantNumeric: 'tabular-nums' },
  wide: { minWidth: '300px', flexGrow: 1 },
  modelField: { minWidth: '280px', flexGrow: 1 },
  modelInputRow: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  modelInput: { flexGrow: 1, minWidth: '180px' },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
  form: { display: 'flex', flexDirection: 'column', gap: '20px', maxWidth: '840px' },
  subPanel: {
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalS,
    paddingTop: '14px',
    borderTop: `1px solid ${tokens.colorNeutralStroke3}`,
  },
  subTitle: {
    fontSize: '12px',
    letterSpacing: '0.04em',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground3,
  },
  priceGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(175px, 1fr))',
    gap: tokens.spacingHorizontalM,
    alignItems: 'start',
  },
  priceInput: { width: '100%', fontVariantNumeric: 'tabular-nums' },
  effortSelect: { minWidth: '220px' },
  priceSourceBadge: {
    fontSize: '12px',
    color: tokens.colorBrandForeground1,
    fontWeight: tokens.fontWeightSemibold,
  },
  todGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
    gap: tokens.spacingHorizontalM,
    alignItems: 'start',
  },
});

export function SettingsPage({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  const [activeAnchor, setActiveAnchor] = useState<string>('sec-models');

  const jumpTo = (id: string) => {
    setActiveAnchor(id);
    const el = document.getElementById(id);
    if (el && typeof el.scrollIntoView === 'function') {
      el.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  return (
    <div className={s.col}>
      <nav className={s.jumpNav} aria-label="设置分类快速跳转" data-testid="settings-jump-nav">
        <span className={s.jumpLabel}>快速定位：</span>
        {JUMP_ITEMS.map((item) => (
          <Button
            key={item.id}
            size="small"
            appearance={activeAnchor === item.id ? 'primary' : 'subtle'}
            className={s.jumpBtn}
            onClick={() => jumpTo(item.id)}
          >
            {item.label}
          </Button>
        ))}
      </nav>

      <div id="sec-models" className={s.anchorGroup}>
        <ModelSettingsSection />
        <ReasoningTranslateSettings />
      </div>

      <div id="sec-spend" className={s.anchorGroup}>
        <SpendSettings overview={overview} />
      </div>

      <div id="sec-reviewer" className={s.anchorGroup}>
        <ReviewerSettings />
      </div>

      <div id="sec-network" className={s.anchorGroup}>
        <WitnessAndProxySettings />
        <NetProxyRulesSettings />
      </div>

      <div id="sec-automation" className={s.anchorGroup}>
        <GamesSettings />
        <AutoRulesSettings />
      </div>

      {overview && (
        <div id="sec-delete" className={s.anchorGroup}>
          <GuardSettings preQuarantine={overview.pre_quarantine} />
        </div>
      )}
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
    <Section title="花费上限" subtitle="三道阈值单独开关、改完即生效；触顶只停自主唤醒，你的指令照常执行" testId="spend-settings">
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
const THINKING_EFFORTS: ThinkingEffort[] = ['default', 'none', 'low', 'medium', 'high'];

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
    <Section
      title="大脑的模型接口"
      subtitle="只填一档时其他档位自动共用；Key 使用 Windows DPAPI 加密保存，永不回显"
      testId="model-settings"
    >
      <Text size={200} className={s.hint}>
        首次启动全部为空，未配置时只运行规则引擎。Guard 语义审查模型不在这里，见下方「安全审查」。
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
  priceCachedIn: string;
  priceReasoningOut: string;
  thinkingEffort: ThinkingEffort;
  proxy: boolean;
  todEnabled: boolean;
  todStartBjt: string;
  todEndBjt: string;
  todOffPeakMult: string;
  todPeakMult: string;
}

function draftFrom(c: ModelTierConfig | null): TierDraft {
  const tod = c?.time_of_day_discount;
  return {
    protocol: c?.protocol ?? 'openai_compatible',
    base_url: c?.base_url ?? '',
    model: c?.model ?? '',
    keyAction: c ? 'keep' : 'set',
    keyValue: '',
    keyEnv: c?.key_env_var ?? '',
    priceIn: String(c?.price.input_per_mtok_cny ?? 0),
    priceOut: String(c?.price.output_per_mtok_cny ?? 0),
    priceCachedIn: c?.price.cached_input_per_mtok_cny != null ? String(c.price.cached_input_per_mtok_cny) : '',
    priceReasoningOut: c?.price.reasoning_output_per_mtok_cny != null ? String(c.price.reasoning_output_per_mtok_cny) : '',
    thinkingEffort: c?.thinking_effort ?? 'default',
    proxy: c?.use_system_proxy ?? false,
    todEnabled: tod?.enabled ?? false,
    todStartBjt: tod?.off_peak_start_bjt ?? '00:30',
    todEndBjt: tod?.off_peak_end_bjt ?? '08:30',
    todOffPeakMult: String(tod?.off_peak_multiplier ?? 0.5),
    todPeakMult: String(tod?.peak_multiplier ?? 1),
  };
}

const HHMM_RE = /^([01]\d|2[0-3]):[0-5]\d$/;

function formatGatewayBalance(res: ModelsBalanceResult): string {
  const curr = (res.currency ?? 'CNY').toUpperCase();
  if (curr === 'CNY' || curr === 'RMB') {
    const val = res.balance ?? res.balance_cny ?? 0;
    return yuan(val);
  }
  const orig = res.balance != null ? `${curr} ${res.balance.toFixed(2)}` : '';
  const approx = res.balance_cny != null ? `（约 ${yuan(res.balance_cny)}）` : '';
  return `${orig}${approx}`.trim();
}

function parseOptionalPrice(raw: string): { ok: true; value: number | null } | { ok: false } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, value: null };
  const n = Number(trimmed);
  if (Number.isFinite(n) && n >= 0 && n <= 100_000) return { ok: true, value: n };
  return { ok: false };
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
  const [fetchedModels, setFetchedModels] = useState<string[]>([]);
  const [fetchedPricing, setFetchedPricing] = useState<Record<string, ModelPricingSuggestion>>({});
  const [priceSource, setPriceSource] = useState<'gateway' | 'builtin' | 'manual' | null>(null);
  const [fetchingModels, setFetchingModels] = useState(false);
  const [fetchStatus, setFetchStatus] = useState<{ ok: boolean; text: string } | null>(null);
  const [checkingBalance, setCheckingBalance] = useState(false);
  const [balanceResult, setBalanceResult] = useState<ModelsBalanceResult | null>(null);

  const set = <K extends keyof TierDraft>(k: K, v: TierDraft[K]) => {
    // 换成别的 Key 处理方式时，已经敲进去的 Key 立即丢掉（不藏在看不见的状态里）
    setD((x) => ({ ...x, [k]: v, ...(k === 'keyAction' && v !== 'set' ? { keyValue: '' } : {}) }));
    if (k === 'protocol' || k === 'base_url') {
      setFetchedModels([]);
      setFetchedPricing({});
      setFetchStatus(null);
      setBalanceResult(null);
    }
    if (k === 'priceIn' || k === 'priceOut' || k === 'priceCachedIn' || k === 'priceReasoningOut') {
      setPriceSource((cur) => (cur ? 'manual' : null));
    }
    setSaved(false);
  };

  const priceIn = Number(d.priceIn);
  const priceOut = Number(d.priceOut);
  const priceInOk = d.priceIn.trim().length > 0 && Number.isFinite(priceIn) && priceIn >= 0 && priceIn <= 100_000;
  const priceOutOk = d.priceOut.trim().length > 0 && Number.isFinite(priceOut) && priceOut >= 0 && priceOut <= 100_000;
  const cachedIn = parseOptionalPrice(d.priceCachedIn);
  const reasoningOut = parseOptionalPrice(d.priceReasoningOut);

  const todStartOk = !d.todEnabled || HHMM_RE.test(d.todStartBjt.trim());
  const todEndOk = !d.todEnabled || HHMM_RE.test(d.todEndBjt.trim());
  const todOffPeakNum = Number(d.todOffPeakMult);
  const todPeakNum = Number(d.todPeakMult);
  const todOffPeakOk = !d.todEnabled || (d.todOffPeakMult.trim().length > 0 && Number.isFinite(todOffPeakNum) && todOffPeakNum >= 0.01 && todOffPeakNum <= 2);
  const todPeakOk = !d.todEnabled || (d.todPeakMult.trim().length > 0 && Number.isFinite(todPeakNum) && todPeakNum >= 0.01 && todPeakNum <= 2);
  const todOk = todStartOk && todEndOk && todOffPeakOk && todPeakOk;

  // 第 3 条：只允许 https，http 只允许本机回环（控制台这一处自己查，Shell 和 Core 另外各查一遍）
  const url = checkBaseUrl(d.base_url);
  const keyOk = d.keyAction === 'set' ? d.keyValue.length > 0 : d.keyAction === 'env' ? /^[A-Za-z_][A-Za-z0-9_]*$/.test(d.keyEnv) : true;
  const valid = url.ok && d.model.trim().length > 0 && priceInOk && priceOutOk && cachedIn.ok && reasoningOut.ok && todOk && keyOk;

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

  const fetchModels = async () => {
    if (!url.ok || fetchingModels) return;
    setFetchingModels(true);
    setFetchStatus(null);
    try {
      const res = await bridge.call('models.fetch', {
        protocol: d.protocol,
        base_url: url.value,
        ...(d.keyAction === 'set' && d.keyValue.length > 0 ? { api_key: d.keyValue } : {}),
        tier,
        use_system_proxy: d.proxy,
      });
      if (!res.ok) {
        setFetchedModels([]);
        setFetchedPricing({});
        setFetchStatus({
          ok: false,
          text: res.error?.trim() || '获取模型列表失败，请检查接口地址、协议和 Key，或直接在上方手填模型名。',
        });
        return;
      }
      const unique = Array.from(new Set(res.models.map((m) => m.trim()).filter((m) => m.length > 0)));
      const pricingMap = res.pricing ?? {};
      setFetchedModels(unique);
      setFetchedPricing(pricingMap);
      const pricedCount = Object.keys(pricingMap).length;
      if (unique.length === 0) {
        setFetchStatus({ ok: false, text: '接口返回了空列表，请直接在上方手填模型名。' });
      } else if (pricedCount > 0) {
        setFetchStatus({ ok: true, text: `已获取 ${unique.length} 个模型（其中 ${pricedCount} 个含参考/网关单价），下拉选择即可自动回填单价。` });
      } else {
        setFetchStatus({ ok: true, text: `已获取 ${unique.length} 个模型，可下拉选择，也可以继续手填。` });
      }
    } catch (e) {
      setFetchedModels([]);
      setFetchedPricing({});
      setFetchStatus({ ok: false, text: rawError(e).message });
    } finally {
      setFetchingModels(false);
    }
  };

  const applySelectedModel = (modelId: string) => {
    const suggestion = fetchedPricing[modelId];
    setD((x) => ({
      ...x,
      model: modelId,
      ...(suggestion
        ? {
            priceIn: String(suggestion.input_per_mtok_cny),
            priceOut: String(suggestion.output_per_mtok_cny),
            priceCachedIn: suggestion.cached_input_per_mtok_cny != null ? String(suggestion.cached_input_per_mtok_cny) : '',
            priceReasoningOut: suggestion.reasoning_output_per_mtok_cny != null ? String(suggestion.reasoning_output_per_mtok_cny) : '',
          }
        : {}),
    }));
    if (suggestion) {
      setPriceSource(suggestion.source);
    }
    setSaved(false);
  };

  const checkBalance = async () => {
    if (!url.ok || checkingBalance) return;
    setCheckingBalance(true);
    setBalanceResult(null);
    try {
      const res = await bridge.call('models.balance', {
        protocol: d.protocol,
        base_url: url.value,
        ...(d.keyAction === 'set' && d.keyValue.length > 0 ? { api_key: d.keyValue } : {}),
        tier,
        use_system_proxy: d.proxy,
      });
      setBalanceResult(res);
    } catch {
      setBalanceResult({ ok: false, supported: false, message: '该网关未提供余额接口' });
    } finally {
      setCheckingBalance(false);
    }
  };

  const save = async () => {
    const key: ModelKeyUpdate =
      d.keyAction === 'set' ? { action: 'set', value: d.keyValue } : d.keyAction === 'env' ? { action: 'env', env_var: d.keyEnv } : { action: d.keyAction };
    // 无论成功与否，Key 都立即从表单里清掉（不留在界面状态里）
    setD((x) => ({ ...x, keyValue: '' }));
    if (!valid || !url.ok || !cachedIn.ok || !reasoningOut.ok || !todOk) return; // 前端再拦一次
    const price: ModelPrice = {
      input_per_mtok_cny: priceIn,
      output_per_mtok_cny: priceOut,
      cached_input_per_mtok_cny: cachedIn.value,
      reasoning_output_per_mtok_cny: reasoningOut.value,
    };
    const todPayload: TimeOfDayDiscountConfig | null | undefined = d.todEnabled
      ? {
          enabled: true,
          off_peak_start_bjt: d.todStartBjt.trim(),
          off_peak_end_bjt: d.todEndBjt.trim(),
          off_peak_multiplier: todOffPeakNum,
          peak_multiplier: todPeakNum,
        }
      : config?.time_of_day_discount != null
        ? null
        : undefined;
    const r = await run(() =>
      bridge.call('models.set', {
        tier,
        config: {
          protocol: d.protocol,
          base_url: url.value,
          model: d.model.trim(),
          key,
          price,
          thinking_effort: d.thinkingEffort,
          use_system_proxy: d.proxy,
          ...(todPayload !== undefined ? { time_of_day_discount: todPayload } : {}),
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
      setFetchedModels([]);
      setFetchedPricing({});
      setPriceSource(null);
      setFetchStatus(null);
      setBalanceResult(null);
    }
  };

  return (
    <div className={s.form} data-testid={`tier-form-${tier}`}>
      <div className={s.subPanel}>
        <Text className={s.subTitle}>接口与模型</Text>
        <div className={s.row}>
          <Field label="协议">
            <Select value={d.protocol} onChange={(_, v) => set('protocol', v.value as ModelProtocol)} aria-label="协议">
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
        </div>

        <div className={s.row}>
          <Field label="模型名" className={s.modelField}>
            <div className={s.modelInputRow}>
              <Input
                className={s.modelInput}
                value={d.model}
                onChange={(_, v) => set('model', v.value)}
                placeholder="例如 deepseek-chat，或拉取后下拉选择"
                aria-label="模型名"
                data-testid="model-name-input"
              />
              <Button
                disabled={!url.ok || fetchingModels || busy}
                onClick={() => void fetchModels()}
                data-testid="fetch-models-btn"
              >
                {fetchingModels ? '获取中…' : '获取模型列表'}
              </Button>
              <Button
                disabled={!url.ok || checkingBalance || busy}
                onClick={() => void checkBalance()}
                data-testid="check-balance-btn"
              >
                {checkingBalance ? '查询中…' : '查询网关余额'}
              </Button>
            </div>
          </Field>
        </div>

        {fetchedModels.length > 0 && (
          <Field label="已获取的模型列表（选择后自动填入模型名与可用单价，仍可手填覆盖）">
            <Select
              aria-label="已获取的模型列表"
              data-testid="fetched-models-select"
              value={fetchedModels.includes(d.model) ? d.model : ''}
              onChange={(_, v) => {
                if (v.value) applySelectedModel(v.value);
              }}
            >
              <option value="">请选择一个模型（共 {fetchedModels.length} 个）</option>
              {fetchedModels.map((m) => {
                const sp = fetchedPricing[m];
                const tag = sp ? (sp.source === 'gateway' ? ' · 网关返回单价' : ' · 内置参考价') : '';
                return (
                  <option key={m} value={m}>
                    {m}
                    {tag}
                  </option>
                );
              })}
            </Select>
          </Field>
        )}

        {fetchStatus && (
          fetchStatus.ok ? (
            <Text size={200} className={s.ok} role="status" data-testid="fetch-models-status">
              {fetchStatus.text}
            </Text>
          ) : (
            <Text size={200} className={s.err} role="alert" data-testid="fetch-models-error">
              <UntrustedText text={fetchStatus.text} />
            </Text>
          )
        )}

        {balanceResult && (
          balanceResult.ok ? (
            <Text size={200} className={s.ok} role="status" data-testid="gateway-balance-value">
              网关实测余额：{formatGatewayBalance(balanceResult)}
            </Text>
          ) : !balanceResult.supported ? (
            <Text size={200} className={s.hint} role="status" data-testid="gateway-balance-unsupported">
              <UntrustedText text={balanceResult.message || '该网关未提供余额接口'} />
            </Text>
          ) : (
            <Text size={200} className={s.hint} role="status" data-testid="gateway-balance-error">
              <UntrustedText text={balanceResult.message || '余额查询未完成'} />
            </Text>
          )
        )}
      </div>

      <div className={s.subPanel}>
        <Text className={s.subTitle}>鉴权 Key</Text>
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
      </div>

      <div className={s.subPanel}>
        <Text className={s.subTitle}>思考强度与计费单价</Text>
        {priceSource && (
          <Text size={200} className={s.priceSourceBadge} data-testid="price-source-badge">
            {priceSource === 'gateway'
              ? '单价来源：网关返回（可手动修改）'
              : priceSource === 'builtin'
                ? '单价来源：内置参考价（可手动修改）'
                : '单价来源：手动修改'}
          </Text>
        )}
        <div className={s.row}>
          <Field label="思考强度" hint="控制推理模型的思考预算；非推理模型保持默认即可">
            <Select
              className={s.effortSelect}
              aria-label="思考强度"
              data-testid="thinking-effort-select"
              value={d.thinkingEffort}
              onChange={(_, v) => set('thinkingEffort', v.value as ThinkingEffort)}
            >
              {THINKING_EFFORTS.map((ef) => (
                <option key={ef} value={ef}>
                  {THINKING_EFFORT_LABELS[ef]}
                </option>
              ))}
            </Select>
          </Field>
          <Switch checked={d.proxy} onChange={(_, v) => set('proxy', v.checked)} label="走系统代理" />
        </div>
        <div className={s.priceGrid}>
          <Field
            label="输入单价（元 / 百万 token）"
            validationState={!priceInOk ? 'error' : 'none'}
            validationMessage={!priceInOk ? '请输入 0–100000 的数字' : undefined}
          >
            <Input className={s.priceInput} type="number" min={0} step={0.1} value={d.priceIn} onChange={(_, v) => set('priceIn', v.value)} aria-label="输入单价" />
          </Field>
          <Field
            label="输出单价（元 / 百万 token）"
            validationState={!priceOutOk ? 'error' : 'none'}
            validationMessage={!priceOutOk ? '请输入 0–100000 的数字' : undefined}
          >
            <Input className={s.priceInput} type="number" min={0} step={0.1} value={d.priceOut} onChange={(_, v) => set('priceOut', v.value)} aria-label="输出单价" />
          </Field>
          <Field
            label="缓存命中输入单价（可选）"
            hint="元 / 百万 token，留空则不单独计价"
            validationState={!cachedIn.ok ? 'error' : 'none'}
            validationMessage={!cachedIn.ok ? '请输入 0–100000 的数字或留空' : undefined}
          >
            <Input
              className={s.priceInput}
              type="number"
              min={0}
              step={0.1}
              value={d.priceCachedIn}
              onChange={(_, v) => set('priceCachedIn', v.value)}
              placeholder="可选"
              aria-label="缓存命中输入单价"
              data-testid="price-cached-in"
            />
          </Field>
          <Field
            label="思考输出单价（可选）"
            hint="元 / 百万 token，留空则按普通输出计价"
            validationState={!reasoningOut.ok ? 'error' : 'none'}
            validationMessage={!reasoningOut.ok ? '请输入 0–100000 的数字或留空' : undefined}
          >
            <Input
              className={s.priceInput}
              type="number"
              min={0}
              step={0.1}
              value={d.priceReasoningOut}
              onChange={(_, v) => set('priceReasoningOut', v.value)}
              placeholder="可选"
              aria-label="思考输出单价"
              data-testid="price-reasoning-out"
            />
          </Field>
        </div>
        <Switch
          checked={d.todEnabled}
          onChange={(_, v) => set('todEnabled', v.checked)}
          label="启用分时优惠计费（如 DeepSeek 官方北京时间 00:30–08:30 低谷半价）"
          data-testid="tod-discount-switch"
        />
        {d.todEnabled && (
          <div className={s.todGrid} data-testid="tod-discount-fields">
            <Field
              label="低谷起点（北京时间）"
              validationState={!todStartOk ? 'error' : 'none'}
              validationMessage={!todStartOk ? '格式 HH:mm' : undefined}
            >
              <Input
                className={s.priceInput}
                value={d.todStartBjt}
                onChange={(_, v) => set('todStartBjt', v.value)}
                placeholder="00:30"
                aria-label="低谷起点"
                data-testid="tod-start-bjt"
              />
            </Field>
            <Field
              label="低谷终点（北京时间）"
              validationState={!todEndOk ? 'error' : 'none'}
              validationMessage={!todEndOk ? '格式 HH:mm' : undefined}
            >
              <Input
                className={s.priceInput}
                value={d.todEndBjt}
                onChange={(_, v) => set('todEndBjt', v.value)}
                placeholder="08:30"
                aria-label="低谷终点"
                data-testid="tod-end-bjt"
              />
            </Field>
            <Field
              label="低谷系数（0.01–2）"
              validationState={!todOffPeakOk ? 'error' : 'none'}
              validationMessage={!todOffPeakOk ? '0.01–2.0' : undefined}
            >
              <Input
                className={s.priceInput}
                type="number"
                min={0.01}
                max={2}
                step={0.05}
                value={d.todOffPeakMult}
                onChange={(_, v) => set('todOffPeakMult', v.value)}
                aria-label="低谷系数"
                data-testid="tod-offpeak-mult"
              />
            </Field>
            <Field
              label="高峰系数（0.01–2）"
              validationState={!todPeakOk ? 'error' : 'none'}
              validationMessage={!todPeakOk ? '0.01–2.0' : undefined}
            >
              <Input
                className={s.priceInput}
                type="number"
                min={0.01}
                max={2}
                step={0.05}
                value={d.todPeakMult}
                onChange={(_, v) => set('todPeakMult', v.value)}
                aria-label="高峰系数"
                data-testid="tod-peak-mult"
              />
            </Field>
          </div>
        )}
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

// ============================================================================ 思考过程机器翻译（Google）

function ReasoningTranslateSettings() {
  const s = useStyles();
  const [enabled, setEnabled] = useReasoningAutoTranslate();
  return (
    <Section title="思考过程翻译" subtitle="按需将非中文推理链译为中文，不改动模型系统提示词">
      <Switch
        checked={enabled}
        onChange={(_, d) => setEnabled(d.checked)}
        label="思考过程机器翻译（Google）"
        data-testid="reasoning-translate-switch"
      />
      <Text size={200} className={s.hint} data-testid="reasoning-translate-privacy-note">
        隐私说明：开启后，当你手动展开非中文的「思考」块时，脱敏后的推理内容会发送至 Google 翻译以显示中文译文；可随时关闭此开关，关闭后仅显示原文。
      </Text>
    </Section>
  );
}

// ============================================================================ Guard 设置

function GuardSettings({ preQuarantine }: { preQuarantine: boolean }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  return (
    <Section title="删除" subtitle="决定删除申请在确认前的安全缓冲方式">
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
