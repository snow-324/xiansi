import {
  Badge,
  Button,
  Field,
  Input,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Radio,
  RadioGroup,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type {
  Overview,
  QqChannelConfig,
  QqChannelConfigSetParams,
  QqChannelStatus,
  QqFriendRequestPolicy,
} from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useAction, useBridge } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { UntrustedText } from '../text/UntrustedText';
import { validateQqWsUrl } from '../validation/qqWsUrl';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: '16px' },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  statusGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))',
    gap: tokens.spacingHorizontalM,
  },
  statusCard: {
    padding: '14px 16px',
    borderRadius: '10px',
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground2,
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
  },
  formGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
    gap: tokens.spacingHorizontalM,
  },
  tokenBox: {
    padding: '12px 14px',
    borderRadius: '8px',
    border: `1px dashed ${tokens.colorPaletteMarigoldBorderActive}`,
    backgroundColor: tokens.colorNeutralBackground2,
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
  },
  tokenCode: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
    wordBreak: 'break-all',
    padding: '8px 10px',
    borderRadius: '6px',
    backgroundColor: tokens.colorNeutralBackground3,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  emergencyBtn: {
    backgroundColor: tokens.colorPaletteRedBackground3,
    color: tokens.colorNeutralForegroundOnBrand,
    ':hover': {
      backgroundColor: tokens.colorPaletteRedForeground1,
      color: tokens.colorNeutralForegroundOnBrand,
    },
  },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200 },
  hint: { color: tokens.colorNeutralForeground3, fontSize: tokens.fontSizeBase200 },
  err: { color: tokens.colorPaletteRedForeground1 },
});

const CONNECTION_STATE_LABELS: Record<string, string> = {
  connected: '已连接',
  connecting: '连接中',
  reconnecting: '重连中',
  disconnected: '已断开',
};

function parsePositiveQq(raw: string, label: string): { value?: number; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (!/^\d{1,18}$/.test(trimmed)) {
    return { error: `${label}必须是正整数 QQ 号` };
  }
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 1) {
    return { error: `${label}必须是有效正整数` };
  }
  return { value: n };
}

function parseAllowedGroups(raw: string): { value?: number[]; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { value: [] };
  const parts = trimmed.split(/[\s,，;；]+/).filter(Boolean);
  if (parts.length > 64) {
    return { error: '白名单小群最多 64 个群号' };
  }
  const result: number[] = [];
  const seen = new Set<number>();
  for (const part of parts) {
    if (!/^\d{1,18}$/.test(part)) {
      return { error: `非法群号：${part}（仅允许正整数群号）` };
    }
    const n = Number(part);
    if (!Number.isSafeInteger(n) || n < 1) {
      return { error: `群号超出范围：${part}` };
    }
    if (!seen.has(n)) {
      seen.add(n);
      result.push(n);
    }
  }
  return { value: result };
}

/**
 * M9-QQ「QQ 渠道」面板：
 * - 状态区：连接状态、小号 self_id 核验态、历史消息补读支持态（不支持时清晰提示降级为仅在线）、
 *   待处理好友申请数、防失控熔断状态与「解除熔断（需提权）」、一键连接/断开与全局急停开关；
 * - 配置表单：bot_qq、owner_qq、本机 ws_url（前端先拦 localhost/非回环/wss）、allowed_groups、
 *   好友申请策略（卡片审批 / 全部拒绝）；
 * - 一次性 Token 生成面板（不回显已有 Token，前端绝不持久化或落日志）。
 */
export function QqChannelPanel({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  const bridge = useBridge();
  const connAct = useAction();
  const resetAct = useAction();
  const stopAct = useAction();
  const saveAct = useAction();
  const tokenAct = useAction();

  const [status, setStatus] = useState<QqChannelStatus | null>(null);
  const [statusErr, setStatusErr] = useState<string | null>(null);

  const [config, setConfig] = useState<QqChannelConfig | null>(null);
  const [configErr, setConfigErr] = useState<string | null>(null);

  const [botQqInput, setBotQqInput] = useState('');
  const [ownerQqInput, setOwnerQqInput] = useState('');
  const [wsUrlInput, setWsUrlInput] = useState('');
  const [groupsInput, setGroupsInput] = useState('');
  const [policy, setPolicy] = useState<QqFriendRequestPolicy>('card');
  const [formValidationErr, setFormValidationErr] = useState<string | null>(null);
  const [wsUrlErr, setWsUrlErr] = useState<string | null>(null);
  const [saveSuccess, setSaveSuccess] = useState<string | null>(null);

  // 仅保存在当前组件内存态，离开/卸载即销毁，绝不落盘或打印日志
  const [oneTimeToken, setOneTimeToken] = useState<string | null>(null);
  const [tokenNote, setTokenNote] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const loadStatus = useCallback(async () => {
    try {
      const res = await bridge.call('qq.channel.status', {});
      setStatus(res);
      setStatusErr(null);
    } catch (e) {
      setStatusErr(describeError(e));
    }
  }, [bridge]);

  const loadConfig = useCallback(async () => {
    try {
      const res = await bridge.call('qq.channel.config_get', {});
      setConfig(res);
      setBotQqInput(res.bot_qq > 0 ? String(res.bot_qq) : '');
      setOwnerQqInput(res.owner_qq > 0 ? String(res.owner_qq) : '');
      setWsUrlInput(res.ws_url ?? '');
      setGroupsInput((res.allowed_groups ?? []).join(', '));
      setPolicy(res.friend_request_policy === 'deny' ? 'deny' : 'card');
      setConfigErr(null);
      setWsUrlErr(null);
    } catch (e) {
      setConfigErr(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void loadStatus();
    void loadConfig();
    return () => {
      setOneTimeToken(null);
    };
  }, [loadStatus, loadConfig]);

  const emergencyStopped = overview?.permission.emergency_stopped ?? status?.emergency_stopped ?? false;
  const connected = status?.connected === true;
  const circuitOpen = status?.circuit_open === true;
  const pendingCount = status?.pending_friend_requests?.length ?? 0;
  const stateLabel = status ? (CONNECTION_STATE_LABELS[status.state] ?? status.state) : '未知';

  const handleToggleConnection = async () => {
    const res = await connAct.run(() =>
      connected ? bridge.call('qq.channel.disconnect', {}) : bridge.call('qq.channel.connect', {}),
    );
    if (res) {
      setStatus(res);
      setStatusErr(null);
    }
  };

  const handleResetCircuit = async () => {
    const res = await resetAct.run(() => bridge.call('qq.channel.reset_circuit', {}));
    if (res) {
      setStatus(res);
      setStatusErr(null);
    }
  };

  const handleToggleEmergency = async () => {
    const res = await stopAct.run(() =>
      emergencyStopped ? bridge.call('emergency.resume', {}) : bridge.call('emergency.stop', {}),
    );
    if (res) {
      await loadStatus();
    }
  };

  const handleWsUrlChange = (next: string) => {
    setWsUrlInput(next);
    setSaveSuccess(null);
    setFormValidationErr(null);
    if (!next.trim()) {
      setWsUrlErr(null);
    } else {
      setWsUrlErr(validateQqWsUrl(next));
    }
  };

  const handleSaveConfig = async () => {
    setSaveSuccess(null);
    setFormValidationErr(null);

    const bot = parsePositiveQq(botQqInput, '小号 QQ');
    if (bot.error) {
      setFormValidationErr(bot.error);
      return;
    }
    const owner = parsePositiveQq(ownerQqInput, '主人 QQ');
    if (owner.error) {
      setFormValidationErr(owner.error);
      return;
    }

    const trimmedWs = wsUrlInput.trim();
    if (trimmedWs) {
      const wsCheck = validateQqWsUrl(wsUrlInput);
      if (wsCheck) {
        setWsUrlErr(wsCheck);
        setFormValidationErr(wsCheck);
        return;
      }
    }

    const groups = parseAllowedGroups(groupsInput);
    if (groups.error) {
      setFormValidationErr(groups.error);
      return;
    }

    const params: QqChannelConfigSetParams = {
      allowed_groups: groups.value ?? [],
      friend_request_policy: policy,
    };
    if (bot.value !== undefined) params.bot_qq = bot.value;
    if (owner.value !== undefined) params.owner_qq = owner.value;
    if (trimmedWs) params.ws_url = wsUrlInput;

    const res = await saveAct.run(() => bridge.call('qq.channel.config_set', params));
    if (res) {
      setConfig(res);
      setWsUrlErr(null);
      setSaveSuccess('QQ 渠道配置已保存（Token 保持由 Guard 加密保存，不回显）。');
    }
  };

  const handleGenerateToken = async () => {
    setCopied(false);
    const res = await tokenAct.run(() => bridge.call('qq.channel.generate_token', {}));
    if (res) {
      setOneTimeToken(res.token);
      setTokenNote(res.note ?? '此 Token 仅显示一次，请立即复制到协议端配置。');
      setConfig((prev) => (prev ? { ...prev, token_configured: true } : prev));
    }
  };

  const handleCopyToken = async () => {
    if (!oneTimeToken) return;
    try {
      await navigator.clipboard?.writeText(oneTimeToken);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  return (
    <div className={s.col} data-testid="qq-channel-panel">
      <Section
        title="QQ 协议端连接与安全状态"
        testId="qq-status-section"
        actions={
          <div className={s.row}>
            <Button size="small" onClick={() => void loadStatus()}>
              刷新状态
            </Button>
            <Button
              size="small"
              appearance="primary"
              disabled={connAct.busy || (!connected && emergencyStopped)}
              onClick={() => void handleToggleConnection()}
              data-testid="qq-connect-toggle-btn"
            >
              {connected ? '断开连接' : '连接协议端'}
            </Button>
            {circuitOpen && (
              <Button
                size="small"
                appearance="secondary"
                disabled={resetAct.busy}
                onClick={() => void handleResetCircuit()}
                data-testid="qq-reset-circuit-btn"
              >
                解除熔断（需提权）
              </Button>
            )}
            <Button
              size="small"
              className={emergencyStopped ? undefined : s.emergencyBtn}
              appearance={emergencyStopped ? 'secondary' : 'primary'}
              disabled={stopAct.busy}
              onClick={() => void handleToggleEmergency()}
              data-testid="qq-emergency-switch"
            >
              {emergencyStopped ? '解除急停' : '急停开关'}
            </Button>
          </div>
        }
      >
        {statusErr && (
          <Text className={s.err} role="alert">
            读取 QQ 渠道状态失败：{statusErr}
          </Text>
        )}
        {connAct.error && (
          <Text className={s.err} role="alert">
            {connected ? '断开' : '连接'}失败：{connAct.error}
          </Text>
        )}
        {resetAct.error && (
          <Text className={s.err} role="alert" data-testid="qq-reset-circuit-error">
            解除熔断失败：{resetAct.error}
          </Text>
        )}
        {stopAct.error && (
          <Text className={s.err} role="alert">
            切换急停状态失败：{stopAct.error}
          </Text>
        )}

        {emergencyStopped && (
          <MessageBar intent="error" data-testid="qq-emergency-banner">
            <MessageBarBody>
              <MessageBarTitle>全局急停已生效</MessageBarTitle>
              已立即清空待发队列、断开 QQ WebSocket 连接并拒绝所有 QQ 外发工具。
            </MessageBarBody>
          </MessageBar>
        )}

        {status && !status.history_api_supported && (
          <MessageBar intent="warning" data-testid="qq-history-degraded-banner">
            <MessageBarBody>
              <MessageBarTitle>历史消息补读不可用（已降级为仅在线）</MessageBarTitle>
              当前协议端不支持历史消息补读接口，断线期间的离线消息不会自动补读，仅接收在线实时消息。
            </MessageBarBody>
          </MessageBar>
        )}

        {circuitOpen && (
          <MessageBar intent="error" data-testid="qq-circuit-open-banner">
            <MessageBarBody>
              <MessageBarTitle>防失控熔断已触发</MessageBarTitle>
              已暂停 QQ 对外发送。原因：
              {status?.circuit_reason ? <UntrustedText text={status.circuit_reason} /> : '触发异常频率或风控保护'}
              。确认安全后可点击上方「解除熔断（需提权）」。
            </MessageBarBody>
          </MessageBar>
        )}

        {!status && !statusErr && <Spinner label="正在读取 QQ 渠道状态…" />}

        {status && (
          <div className={s.statusGrid}>
            <div className={s.statusCard} data-testid="qq-connection-card">
              <div className={s.row}>
                <Text weight="semibold">协议端连接与核验</Text>
                <Badge
                  appearance="filled"
                  color={connected ? 'success' : status.state === 'reconnecting' || status.state === 'connecting' ? 'warning' : 'subtle'}
                  data-testid="qq-connection-badge"
                >
                  {stateLabel}
                </Badge>
              </div>
              <KeyValues
                items={[
                  [
                    '小号 self_id 核验',
                    <Badge
                      appearance="tint"
                      color={status.self_id_verified ? 'success' : 'warning'}
                      data-testid="qq-self-id-badge"
                    >
                      {status.self_id_verified ? '已核验一致' : '未核验'}
                    </Badge>,
                  ],
                  [
                    '历史消息补读',
                    <Badge
                      appearance="tint"
                      color={status.history_api_supported ? 'success' : 'warning'}
                      data-testid="qq-history-support-badge"
                    >
                      {status.history_api_supported ? '支持离线补读' : '不支持（已降级为仅在线）'}
                    </Badge>,
                  ],
                  [
                    '待处理好友申请',
                    <span data-testid="qq-pending-friend-count">
                      {pendingCount > 0 ? `${pendingCount} 条（请到「待确认卡片」审批）` : '0 条'}
                    </span>,
                  ],
                  [
                    '今日已发 / 丢弃超限帧',
                    `${status.messages_sent_today} 条 · 丢弃 ${status.dropped_oversized_frames} 帧`,
                  ],
                ]}
              />
              <Text className={s.hint}>
                Guard 作为 OneBot 11 正向 WebSocket 客户端仅连向本机回环地址，宿主机零注入、不占显存。
              </Text>
            </div>

            <div className={s.statusCard} data-testid="qq-circuit-card">
              <div className={s.row}>
                <Text weight="semibold">防失控熔断状态</Text>
                <Badge
                  appearance="filled"
                  color={circuitOpen ? 'danger' : 'success'}
                  data-testid="qq-circuit-badge"
                >
                  {circuitOpen ? '熔断中' : '运行正常'}
                </Badge>
              </div>
              <KeyValues
                items={[
                  ['熔断开关', circuitOpen ? '已暂停 QQ 发送（需提权解除）' : '未触发'],
                  [
                    '熔断原因',
                    status.circuit_reason ? (
                      <span data-testid="qq-circuit-reason">
                        <UntrustedText text={status.circuit_reason} />
                      </span>
                    ) : (
                      '无'
                    ),
                  ],
                  [
                    '最近错误',
                    status.last_error ? <UntrustedText text={status.last_error} /> : '无',
                  ],
                ]}
              />
              <Text className={s.hint}>
                单群 1 分钟超过 50 条、全账号超过 100 条或命中风控下线时立即熔断，解除须经 ADR-036 提权确认。
              </Text>
            </div>
          </div>
        )}
      </Section>

      <Section title="QQ 渠道配置" testId="qq-config-section">
        {configErr && (
          <Text className={s.err} role="alert">
            读取 QQ 配置失败：{configErr}
          </Text>
        )}

        <div className={s.formGrid}>
          <Field label="小号 QQ（bot_qq）" hint="用于连接后核对 get_login_info 返回的 self_id">
            <Input
              value={botQqInput}
              onChange={(_, d) => {
                setBotQqInput(d.value);
                setSaveSuccess(null);
                setFormValidationErr(null);
              }}
              placeholder="例如 10008888"
              aria-label="小号 QQ（bot_qq）"
              data-testid="qq-bot-qq-input"
            />
          </Field>

          <Field label="主人 QQ（owner_qq）" hint="仅 private + friend 且匹配此 QQ 号才判为主人私聊">
            <Input
              value={ownerQqInput}
              onChange={(_, d) => {
                setOwnerQqInput(d.value);
                setSaveSuccess(null);
                setFormValidationErr(null);
              }}
              placeholder="例如 20009999"
              aria-label="主人 QQ（owner_qq）"
              data-testid="qq-owner-qq-input"
            />
          </Field>
        </div>

        <Field
          label="本机 WebSocket 地址（ws_url）"
          hint="仅允许 ws://127.0.0.1:<port> 或 ws://[::1]:<port>（拒绝 localhost、非回环与 wss）"
          validationState={wsUrlErr ? 'error' : undefined}
          validationMessage={wsUrlErr ? <span data-testid="qq-ws-url-error">{wsUrlErr}</span> : undefined}
        >
          <Input
            value={wsUrlInput}
            onChange={(_, d) => handleWsUrlChange(d.value)}
            placeholder="ws://127.0.0.1:3001"
            aria-label="本机 WebSocket 地址（ws_url）"
            data-testid="qq-ws-url-input"
          />
        </Field>

        <Field label="白名单小群（allowed_groups）" hint="多个群号用逗号或空格分隔（最多 64 个）；不在列表内的群消息直接丢弃">
          <Input
            value={groupsInput}
            onChange={(_, d) => {
              setGroupsInput(d.value);
              setSaveSuccess(null);
              setFormValidationErr(null);
            }}
            placeholder="例如 90001234, 90005678"
            aria-label="白名单小群（allowed_groups）"
            data-testid="qq-allowed-groups-input"
          />
        </Field>

        <Field label="好友申请策略（friend_request_policy）">
          <RadioGroup
            value={policy}
            onChange={(_, d) => {
              setPolicy(d.value === 'deny' ? 'deny' : 'card');
              setSaveSuccess(null);
            }}
            data-testid="qq-friend-policy-group"
          >
            <Radio value="card" label="卡片审批（默认：生成审批卡片由主人亲自同意或拒绝，72 小时超时自动拒绝）" />
            <Radio value="deny" label="全部拒绝（收到好友申请时直接拒绝，不生成审批卡片）" />
          </RadioGroup>
        </Field>

        {formValidationErr && (
          <Text className={s.err} role="alert" data-testid="qq-config-validation-error">
            {formValidationErr}
          </Text>
        )}
        {saveAct.error && (
          <Text className={s.err} role="alert">
            保存配置失败：{saveAct.error}
          </Text>
        )}
        {saveSuccess && (
          <MessageBar intent="success" data-testid="qq-config-saved">
            <MessageBarBody>{saveSuccess}</MessageBarBody>
          </MessageBar>
        )}

        <div className={s.row}>
          <Button
            appearance="primary"
            disabled={saveAct.busy}
            onClick={() => void handleSaveConfig()}
            data-testid="qq-config-save-btn"
          >
            保存配置
          </Button>
        </div>
      </Section>

      <Section
        title="鉴权 Token（仅生成时显示一次）"
        testId="qq-token-section"
        actions={
          <Button
            size="small"
            appearance="secondary"
            disabled={tokenAct.busy}
            onClick={() => void handleGenerateToken()}
            data-testid="qq-generate-token-btn"
          >
            生成新 Token
          </Button>
        }
      >
        <div className={s.row}>
          <Text size={200}>当前状态：</Text>
          <Badge
            appearance="tint"
            color={config?.token_configured ? 'success' : 'subtle'}
            data-testid="qq-token-status"
          >
            {config?.token_configured ? '已配置（Guard DPAPI 加密保存，不回显已有 Token）' : '未配置'}
          </Badge>
        </div>

        <Text className={s.hint}>
          已有 Token 永不回显。点击「生成新 Token」将由 Guard 生成 32 字节强随机值并覆盖保存，仅在下方一次性展示供复制到协议端。
        </Text>

        {tokenAct.error && (
          <Text className={s.err} role="alert">
            生成 Token 失败：{tokenAct.error}
          </Text>
        )}

        {oneTimeToken && (
          <div className={s.tokenBox} data-testid="qq-one-time-token-panel">
            <MessageBar intent="warning">
              <MessageBarBody>
                <MessageBarTitle>请立即复制，离开后无法再次查看</MessageBarTitle>
                {tokenNote ?? '此 Token 仅显示一次，请立即复制到协议端配置。'}
              </MessageBarBody>
            </MessageBar>
            <code className={s.tokenCode} data-testid="qq-one-time-token">
              {oneTimeToken}
            </code>
            <div className={s.row}>
              <Button size="small" appearance="primary" onClick={() => void handleCopyToken()} data-testid="qq-copy-token-btn">
                {copied ? '已复制' : '一键复制'}
              </Button>
              <Button
                size="small"
                appearance="subtle"
                onClick={() => {
                  setOneTimeToken(null);
                  setCopied(false);
                }}
                data-testid="qq-hide-token-btn"
              >
                我已复制并隐藏
              </Button>
            </div>
          </div>
        )}
      </Section>
    </div>
  );
}
