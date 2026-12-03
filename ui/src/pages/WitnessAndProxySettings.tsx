import {
  Button,
  Field,
  Input,
  makeStyles,
  Select,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useEffect, useState } from 'react';
import type { OutboundProxyConfig, WitnessConfig, WitnessTestResult } from '../bridge/contract';
import { rawError, type RawError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { BackendError } from '../components/BackendError';
import { KeyValues, Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';
import { checkBaseUrl } from '../validation/baseUrl';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  form: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS, maxWidth: '720px' },
  row: { display: 'flex', gap: tokens.spacingHorizontalM, alignItems: 'flex-end', flexWrap: 'wrap' },
  wide: { minWidth: '320px', flexGrow: 1 },
  hint: { color: tokens.colorNeutralForeground3 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
  err: { color: tokens.colorPaletteRedForeground1 },
});

/**
 * M7-5 设置页新增配置区：
 * 1) 机外 HTTPS 见证（`witness.get` / `witness.set` / `witness.test`）：仅展示主机名，绝不回显完整推送 URL 或密钥；
 * 2) Guard 显式出站代理（`proxy.get` / `proxy.set`）：供服务账户下审查模型与机外见证共用。
 */
export function WitnessAndProxySettings() {
  const s = useStyles();
  return (
    <div className={s.col}>
      <WitnessSettingsSection />
      <ProxySettingsSection />
    </div>
  );
}

function WitnessSettingsSection() {
  const s = useStyles();
  const bridge = useBridge();
  const [cfg, setCfg] = useState<WitnessConfig | null>(null);
  const [loadErr, setLoadErr] = useState<RawError | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<RawError | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);
  const [testRes, setTestRes] = useState<WitnessTestResult | null>(null);

  // 推送 URL 含密钥，按密码框处理；提交后立即从组件状态清空，永不回显。
  const [urlInput, setUrlInput] = useState('');
  const [method, setMethod] = useState<'POST' | 'GET'>('POST');
  const [body, setBody] = useState<'json' | 'text'>('json');
  const [proxyInput, setProxyInput] = useState('');

  useEffect(() => {
    bridge
      .call('witness.get', {})
      .then((r) => {
        setCfg(r);
        if (r.method) setMethod(r.method);
        if (r.body) setBody(r.body);
        setProxyInput(r.proxy_url ?? '');
      })
      .catch((e: unknown) => setLoadErr(rawError(e)));
  }, [bridge]);

  const urlCheck = checkBaseUrl(urlInput);
  const proxyTrimmed = proxyInput.trim();
  const proxyCheck = proxyTrimmed.length > 0 ? checkBaseUrl(proxyTrimmed) : null;
  const canSave = urlCheck.ok && (proxyCheck === null || proxyCheck.ok);

  const run = async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setErr(null);
    setSavedMsg(null);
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
    const submittedUrl = urlCheck.ok ? urlCheck.value : '';
    const submittedProxy = proxyCheck?.ok ? proxyCheck.value : null;
    // 无论成功或失败，立即清空含密钥的推送 URL 输入框
    setUrlInput('');
    if (!canSave || !urlCheck.ok) return;
    const r = await run(() =>
      bridge.call('witness.set', {
        mode: 'set',
        url: submittedUrl,
        method,
        body,
        ...(submittedProxy ? { proxy_url: submittedProxy } : {}),
      }),
    );
    if (r) {
      setCfg(r);
      setTestRes(null);
      setSavedMsg('机外见证已保存（推送地址与密钥已由 Guard 加密保存，不回显）');
    }
  };

  const turnOff = async () => {
    setUrlInput('');
    const r = await run(() => bridge.call('witness.set', { mode: 'off' }));
    if (r) {
      setCfg(r);
      setProxyInput('');
      setTestRes(null);
      setSavedMsg('机外见证已关闭');
    }
  };

  const sendTest = async () => {
    setTestRes(null);
    const r = await run(() => bridge.call('witness.test', {}));
    if (r) setTestRes(r);
  };

  return (
    <Section title="机外 HTTPS 见证" testId="witness-settings">
      <Text size={200} className={s.hint}>
        将审计链头序号、16 位短哈希与事件名推送到机外服务（如 Bark、Server酱、ntfy），不含任何私人内容。推送地址由 Guard 用 DPAPI 加密保存，界面仅显示主机名，绝不回显完整路径或密钥。修改此配置将弹出一次 Windows UAC 确认窗口。
      </Text>
      <BackendError error={loadErr} prefix="读取失败" />
      {!cfg && !loadErr && <Spinner size="tiny" />}
      {cfg && (
        <div className={s.form}>
          <KeyValues
            testId="witness-status-kv"
            items={[
              ['当前状态', cfg.configured ? '已配置' : '未配置'],
              cfg.host && ['推送主机', <UntrustedText text={cfg.host} path showWarnings={false} data-testid="witness-host" />],
              cfg.configured && ['方式', `${cfg.method ?? 'POST'} / ${cfg.body ?? 'json'}`],
              ['最近成功', cfg.last_ok_at ? formatTime(cfg.last_ok_at) : '—'],
              ['待补发条数', String(cfg.pending_count)],
              cfg.last_error && ['最近错误', <UntrustedText text={cfg.last_error} />],
            ]}
          />
          <Field
            label="推送 URL（只发送一次，保存后立即清空且永不回显）"
            validationState={urlInput && !urlCheck.ok ? 'error' : 'none'}
            validationMessage={urlInput && !urlCheck.ok ? urlCheck.message : undefined}
          >
            <Input
              type="password"
              autoComplete="new-password"
              spellCheck={false}
              value={urlInput}
              onChange={(_, d) => setUrlInput(d.value)}
              placeholder="https://api.day.app/your-push-key/"
              aria-label="机外见证推送 URL"
              data-testid="witness-url-input"
            />
          </Field>
          <div className={s.row}>
            <Field label="HTTP 方法">
              <Select value={method} onChange={(_, d) => setMethod(d.value as 'POST' | 'GET')} aria-label="机外见证方法">
                <option value="POST">POST</option>
                <option value="GET">GET</option>
              </Select>
            </Field>
            <Field label="消息体格式">
              <Select value={body} onChange={(_, d) => setBody(d.value as 'json' | 'text')} aria-label="机外见证格式">
                <option value="json">JSON</option>
                <option value="text">纯文本</option>
              </Select>
            </Field>
            <Field
              label="专用代理（可选，留空则沿用下方显式代理）"
              className={s.wide}
              validationState={proxyCheck && !proxyCheck.ok ? 'error' : 'none'}
              validationMessage={proxyCheck && !proxyCheck.ok ? proxyCheck.message : undefined}
            >
              <Input
                value={proxyInput}
                onChange={(_, d) => setProxyInput(d.value)}
                placeholder="http://127.0.0.1:7897"
                aria-label="机外见证代理 URL"
              />
            </Field>
          </div>
          <div className={s.row}>
            <Button appearance="primary" disabled={!canSave || busy} onClick={() => void save()}>
              保存机外见证
            </Button>
            <Button disabled={!cfg.configured || busy} onClick={() => void sendTest()}>
              发送测试推送
            </Button>
            {cfg.configured && (
              <Button disabled={busy} onClick={() => void turnOff()}>
                关闭机外见证
              </Button>
            )}
          </div>
          {savedMsg && (
            <Text className={s.ok} role="status">
              {savedMsg}
            </Text>
          )}
          {testRes && (
            <Text className={testRes.sent ? s.ok : s.err} role="status" data-testid="witness-test-result">
              {testRes.sent
                ? `测试推送成功（HTTP ${testRes.status_code ?? 200}）`
                : `测试推送未成功：${testRes.error ?? '未知错误'}`}
            </Text>
          )}
          <BackendError error={err} />
        </div>
      )}
    </Section>
  );
}

function ProxySettingsSection() {
  const s = useStyles();
  const bridge = useBridge();
  const [cfg, setCfg] = useState<OutboundProxyConfig | null>(null);
  const [loadErr, setLoadErr] = useState<RawError | null>(null);
  const [proxyInput, setProxyInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<RawError | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  useEffect(() => {
    bridge
      .call('proxy.get', {})
      .then((r) => {
        setCfg(r);
        setProxyInput(r.proxy_url ?? '');
      })
      .catch((e: unknown) => setLoadErr(rawError(e)));
  }, [bridge]);

  const check = checkBaseUrl(proxyInput);

  const run = async <T,>(fn: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    setErr(null);
    setSavedMsg(null);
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
    if (!check.ok) return;
    const r = await run(() => bridge.call('proxy.set', { mode: 'set', proxy_url: check.value }));
    if (r) {
      setCfg(r);
      setProxyInput(r.proxy_url ?? check.value);
      setSavedMsg('显式出站代理已保存');
    }
  };

  const turnOff = async () => {
    const r = await run(() => bridge.call('proxy.set', { mode: 'off' }));
    if (r) {
      setCfg(r);
      setProxyInput('');
      setSavedMsg('显式出站代理已关闭');
    }
  };

  return (
    <Section title="Guard 显式出站代理" testId="proxy-settings">
      <Text size={200} className={s.hint}>
        Guard 以独立服务账户运行时无法读取你个人账户的系统代理。若审查模型或机外见证需要走本机代理（如 http://127.0.0.1:7897），请在此显式填写。修改此配置将弹出一次 Windows UAC 确认窗口。
      </Text>
      <BackendError error={loadErr} prefix="读取失败" />
      {!cfg && !loadErr && <Spinner size="tiny" />}
      {cfg && (
        <div className={s.form}>
          <KeyValues
            items={[
              ['当前状态', cfg.configured ? '已启用' : '未配置（直连）'],
              cfg.proxy_url && ['代理地址', <UntrustedText text={cfg.proxy_url} path showWarnings={false} data-testid="proxy-url-value" />],
            ]}
          />
          <div className={s.row}>
            <Field
              label="代理地址"
              className={s.wide}
              validationState={proxyInput && !check.ok ? 'error' : 'none'}
              validationMessage={proxyInput && !check.ok ? check.message : undefined}
            >
              <Input
                value={proxyInput}
                onChange={(_, d) => setProxyInput(d.value)}
                placeholder="http://127.0.0.1:7897"
                aria-label="Guard 显式代理 URL"
                data-testid="proxy-url-input"
              />
            </Field>
            <Button appearance="primary" disabled={!check.ok || busy} onClick={() => void save()}>
              保存代理
            </Button>
            {cfg.configured && (
              <Button disabled={busy} onClick={() => void turnOff()}>
                关闭代理
              </Button>
            )}
          </div>
          {savedMsg && (
            <Text className={s.ok} role="status">
              {savedMsg}
            </Text>
          )}
          <BackendError error={err} />
        </div>
      )}
    </Section>
  );
}
