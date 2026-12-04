import {
  Button,
  Field,
  Input,
  makeStyles,
  MessageBar,
  MessageBarBody,
  Spinner,
  Text,
  Textarea,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { NetProxyRules, NetProxyStatus } from '../bridge/contract';
import { rawError, type RawError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { BackendError } from '../components/BackendError';
import { KeyValues, Section } from '../components/Section';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS, maxWidth: '720px' },
  row: { display: 'flex', gap: tokens.spacingHorizontalM, alignItems: 'center', flexWrap: 'wrap' },
  hint: { color: tokens.colorNeutralForeground3 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
});

function parseDomainLines(raw: string): { ok: true; domains: string[] } | { ok: false; message: string } {
  const lines = raw
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  for (const d of lines) {
    if (d.includes('://') || d.includes('/') || d.includes('\\') || d.includes(':') || /\s/.test(d)) {
      return { ok: false, message: `域名格式不正确：${d}（请只填域名或 *.example.com）` };
    }
    const bare = d.startsWith('*.') ? d.slice(2) : d;
    if (!/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(bare)) {
      return { ok: false, message: `域名格式不正确：${d}` };
    }
  }
  return { ok: true, domains: lines };
}

function parsePorts(raw: string): { ok: true; ports: number[] } | { ok: false; message: string } {
  const tokensList = raw
    .split(/[,，\s]+/)
    .map((x) => x.trim())
    .filter((x) => x.length > 0);
  if (tokensList.length === 0) {
    return { ok: false, message: '至少需要一个允许端口（如 80, 443）' };
  }
  const ports: number[] = [];
  for (const t of tokensList) {
    if (!/^\d+$/.test(t)) return { ok: false, message: `端口必须是整数：${t}` };
    const n = Number(t);
    if (!Number.isInteger(n) || n < 1 || n > 65535) return { ok: false, message: `端口必须在 1–65535 之间：${t}` };
    if (!ports.includes(n)) ports.push(n);
  }
  return { ok: true, ports };
}

export function NetProxyRulesSettings() {
  const s = useStyles();
  const bridge = useBridge();
  const [status, setStatus] = useState<NetProxyStatus | null>(null);
  const [rules, setRules] = useState<NetProxyRules | null>(null);
  const [allowText, setAllowText] = useState('');
  const [blockText, setBlockText] = useState('');
  const [portsText, setPortsText] = useState('80, 443');
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [saved, setSaved] = useState(false);
  const [err, setErr] = useState<RawError | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setErr(null);
    try {
      const [st, r] = await Promise.all([bridge.call('net_proxy.status', {}), bridge.call('net_proxy.rules.get', {})]);
      setStatus(st);
      setRules(r);
      setAllowText(r.platform_allowlist.join('\n'));
      setBlockText(r.sandbox_blocklist.join('\n'));
      setPortsText(r.allowed_ports.join(', '));
    } catch (e) {
      setErr(rawError(e));
    } finally {
      setLoading(false);
    }
  }, [bridge]);

  useEffect(() => {
    void load();
  }, [load]);

  const allowCheck = parseDomainLines(allowText);
  const blockCheck = parseDomainLines(blockText);
  const portsCheck = parsePorts(portsText);
  const formValid = allowCheck.ok && blockCheck.ok && portsCheck.ok;

  const save = async () => {
    if (!allowCheck.ok || !blockCheck.ok || !portsCheck.ok) return;
    setBusy(true);
    setSaved(false);
    setErr(null);
    try {
      const updated = await bridge.call('net_proxy.rules.set', {
        platform_allowlist: allowCheck.domains,
        sandbox_blocklist: blockCheck.domains,
        allowed_ports: portsCheck.ports,
      });
      setRules(updated);
      const st = await bridge.call('net_proxy.status', {});
      setStatus(st);
      setSaved(true);
    } catch (e) {
      setErr(rawError(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Section title="出站代理白/黑名单（沙箱与双浏览器）" testId="net-proxy-rules-settings">
      {loading && <Spinner size="small" label="正在读取出站代理状态与规则…" />}
      {!loading && (
        <div className={s.col}>
          {status && (
            <KeyValues
              testId="net-proxy-status"
              items={[
                ['代理状态', status.running ? `运行中（${status.bind_address}:${status.listen_port}）` : '已停止'],
                ['活跃会话数', String(status.active_sessions)],
                ['规则版本', rules ? `v${rules.version}` : '—'],
              ]}
            />
          )}

          <MessageBar intent="info">
            <MessageBarBody>修改出站代理规则属于高敏安全配置，保存时将弹出一次 Windows UAC 确认窗口。</MessageBarBody>
          </MessageBar>

          <Field
            label="平台浏览器域名白名单（每行一个域名，支持 *.example.com）"
            validationState={allowCheck.ok ? 'none' : 'error'}
            validationMessage={allowCheck.ok ? undefined : allowCheck.message}
          >
            <Textarea
              rows={4}
              value={allowText}
              onChange={(_, d) => {
                setAllowText(d.value);
                setSaved(false);
              }}
              data-testid="net-proxy-allowlist-input"
            />
          </Field>

          <Field
            label="自由区沙箱 / 探索浏览器黑名单（每行一个域名）"
            validationState={blockCheck.ok ? 'none' : 'error'}
            validationMessage={blockCheck.ok ? undefined : blockCheck.message}
          >
            <Textarea
              rows={3}
              value={blockText}
              onChange={(_, d) => {
                setBlockText(d.value);
                setSaved(false);
              }}
              data-testid="net-proxy-blocklist-input"
            />
          </Field>

          <Field
            label="允许端口（逗号分隔，1–65535）"
            validationState={portsCheck.ok ? 'none' : 'error'}
            validationMessage={portsCheck.ok ? undefined : portsCheck.message}
          >
            <Input
              value={portsText}
              onChange={(_, d) => {
                setPortsText(d.value);
                setSaved(false);
              }}
              data-testid="net-proxy-ports-input"
            />
          </Field>

          <div className={s.row}>
            <Button appearance="primary" disabled={!formValid || busy} onClick={() => void save()}>
              保存出站代理规则
            </Button>
            {saved && <Text className={s.ok}>规则已保存并生效</Text>}
          </div>
          <BackendError error={err} />
        </div>
      )}
    </Section>
  );
}
