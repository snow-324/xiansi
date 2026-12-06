import {
  Badge,
  Button,
  Field,
  Input,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Spinner,
  Text,
  Textarea,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { BiliStatus, Overview, PublicPersonaResult } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useAction, useBridge } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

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
  personaView: {
    margin: 0,
    padding: '12px 14px',
    borderRadius: '8px',
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground2,
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
    whiteSpace: 'pre-wrap',
    overflowWrap: 'anywhere',
    maxHeight: '320px',
    overflowY: 'auto',
  },
  personaEditor: {
    width: '100%',
    fontFamily: tokens.fontFamilyMonospace,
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

const LOGIN_STATE_LABELS: Record<string, string> = {
  logged_in: '已登录',
  logged_out: '未登录',
  logging_in: '等待扫码登录',
  expired: '登录态已过期',
};

/**
 * M9 Phase 1「B 站渠道」面板：
 * - 显示 B 站小号登录状态、风控冷却状态（-352/-412 熔断）
 * - 一键启动隔离平台浏览器扫码登录（bili.login.start）
 * - 急停开关（emergency.stop / emergency.resume）
 * - 公开人设 PUBLIC_PERSONA.md 查看与编辑（persona.public.get / persona.public.set）
 */
export function BiliChannelPanel({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  const bridge = useBridge();
  const loginAct = useAction();
  const stopAct = useAction();
  const personaAct = useAction();

  const [status, setStatus] = useState<BiliStatus | null>(null);
  const [statusErr, setStatusErr] = useState<string | null>(null);
  const [loginNotice, setLoginNotice] = useState<string | null>(null);

  const [persona, setPersona] = useState<PublicPersonaResult | null>(null);
  const [personaErr, setPersonaErr] = useState<string | null>(null);
  const [editingPersona, setEditingPersona] = useState(false);
  const [personaDraft, setPersonaDraft] = useState('');
  const [personaReason, setPersonaReason] = useState('');
  const [personaSavedMsg, setPersonaSavedMsg] = useState<string | null>(null);

  const loadStatus = useCallback(async () => {
    try {
      const res = await bridge.call('bili.status', {});
      setStatus(res);
      setStatusErr(null);
    } catch (e) {
      setStatusErr(describeError(e));
    }
  }, [bridge]);

  const loadPersona = useCallback(async () => {
    try {
      const res = await bridge.call('persona.public.get', {});
      setPersona(res);
      setPersonaDraft(res.content);
      setPersonaErr(null);
    } catch (e) {
      setPersonaErr(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  useEffect(() => {
    void loadPersona();
  }, [loadPersona]);

  const emergencyStopped = overview?.permission.emergency_stopped ?? status?.emergency_stopped ?? false;
  const cooldownActive = status?.cooldown_active === true || status?.circuit_open === true;
  const cooldownReason = status?.cooldown_reason ?? status?.circuit_reason ?? null;
  const loginLabel = status ? (LOGIN_STATE_LABELS[status.login_state] ?? status.login_state) : '未知';

  const handleStartLogin = async () => {
    setLoginNotice(null);
    const res = await loginAct.run(() => bridge.call('bili.login.start', {}));
    if (res) {
      setLoginNotice(res.message ?? '已启动隔离平台浏览器，请使用 B 站小号亲手扫码登录。');
      await loadStatus();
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

  const handleSavePersona = async () => {
    setPersonaSavedMsg(null);
    const trimmedReason = personaReason.trim();
    const res = await personaAct.run(() =>
      bridge.call(
        'persona.public.set',
        trimmedReason ? { content: personaDraft, reason: trimmedReason.slice(0, 200) } : { content: personaDraft },
      ),
    );
    if (res) {
      setPersonaSavedMsg(`已保存 PUBLIC_PERSONA.md（${formatTime(res.updated_at)}）`);
      setEditingPersona(false);
      setPersonaReason('');
      await loadPersona();
    }
  };

  return (
    <div className={s.col} data-testid="bili-channel-panel">
      <Section
        title="B 站小号与风控状态"
        testId="bili-status-section"
        actions={
          <div className={s.row}>
            <Button size="small" onClick={() => void loadStatus()}>
              刷新状态
            </Button>
            <Button
              size="small"
              appearance="primary"
              disabled={loginAct.busy || emergencyStopped}
              onClick={() => void handleStartLogin()}
              data-testid="bili-login-start-btn"
            >
              一键启动扫码登录
            </Button>
            <Button
              size="small"
              className={emergencyStopped ? undefined : s.emergencyBtn}
              appearance={emergencyStopped ? 'secondary' : 'primary'}
              disabled={stopAct.busy}
              onClick={() => void handleToggleEmergency()}
              data-testid="bili-emergency-switch"
            >
              {emergencyStopped ? '解除急停' : '急停开关'}
            </Button>
          </div>
        }
      >
        {statusErr && (
          <Text className={s.err} role="alert">
            读取 B 站状态失败：{statusErr}
          </Text>
        )}
        {loginAct.error && (
          <Text className={s.err} role="alert">
            启动扫码登录失败：{loginAct.error}
          </Text>
        )}
        {stopAct.error && (
          <Text className={s.err} role="alert">
            切换急停状态失败：{stopAct.error}
          </Text>
        )}
        {loginNotice && (
          <MessageBar intent="info" data-testid="bili-login-notice">
            <MessageBarBody>
              <UntrustedText text={loginNotice} />
            </MessageBarBody>
          </MessageBar>
        )}
        {emergencyStopped && (
          <MessageBar intent="error" data-testid="bili-emergency-banner">
            <MessageBarBody>
              <MessageBarTitle>渠道急停已生效</MessageBarTitle>
              已立即中断一切对外发送、视频投稿与平台浏览器会话。
            </MessageBarBody>
          </MessageBar>
        )}

        {!status && !statusErr && <Spinner label="正在读取 B 站渠道状态…" />}

        {status && (
          <div className={s.statusGrid}>
            <div className={s.statusCard} data-testid="bili-login-card">
              <div className={s.row}>
                <Text weight="semibold">小号登录状态</Text>
                <Badge
                  appearance="filled"
                  color={status.logged_in ? 'success' : status.login_state === 'logging_in' ? 'warning' : 'subtle'}
                  data-testid="bili-login-badge"
                >
                  {loginLabel}
                </Badge>
              </div>
              <KeyValues
                items={[
                  [
                    '小号昵称',
                    status.account_name ? (
                      <span data-testid="bili-account-name">
                        <UntrustedText text={status.account_name} showWarnings={false} />
                      </span>
                    ) : (
                      '—'
                    ),
                  ],
                  ['UID', status.uid ? <span className={s.mono}>{status.uid}</span> : '—'],
                  ['今日互动 / 投稿', `${status.actions_today ?? 0} 次互动 · ${status.videos_uploaded_today ?? 0} 条投稿`],
                  ['更新时间', formatTime(status.updated_at)],
                ]}
              />
              <Text className={s.hint}>仅使用独立小号并在隔离平台浏览器中由主人亲手扫码登录，闲思永不自动过验证码。</Text>
            </div>

            <div className={s.statusCard} data-testid="bili-cooldown-card">
              <div className={s.row}>
                <Text weight="semibold">风控冷却状态</Text>
                <Badge
                  appearance="filled"
                  color={cooldownActive ? 'danger' : 'success'}
                  data-testid="bili-cooldown-badge"
                >
                  {cooldownActive ? '风控冷却中' : '运行正常'}
                </Badge>
              </div>
              <KeyValues
                items={[
                  ['熔断开关', cooldownActive ? '已触发自动熔断暂停' : '未触发'],
                  [
                    '冷却原因',
                    cooldownReason ? (
                      <span data-testid="bili-cooldown-reason">
                        <UntrustedText text={cooldownReason} />
                      </span>
                    ) : (
                      '无'
                    ),
                  ],
                  ['预计恢复', status.cooldown_until ? formatTime(status.cooldown_until) : '—'],
                  [
                    '最近错误',
                    status.last_error ? <UntrustedText text={status.last_error} /> : '无',
                  ],
                ]}
              />
              <Text className={s.hint}>命中 -352 / -412 时立即熔断暂停，不重试、不硬刚验证码。</Text>
            </div>
          </div>
        )}
      </Section>

      <Section
        title="公开人设（PUBLIC_PERSONA.md）"
        testId="bili-persona-section"
        actions={
          <div className={s.row}>
            {!editingPersona ? (
              <Button
                size="small"
                appearance="primary"
                disabled={!persona}
                onClick={() => {
                  setPersonaSavedMsg(null);
                  setPersonaDraft(persona?.content ?? '');
                  setEditingPersona(true);
                }}
                data-testid="persona-edit-btn"
              >
                编辑公开人设
              </Button>
            ) : (
              <>
                <Button
                  size="small"
                  appearance="primary"
                  disabled={personaAct.busy}
                  onClick={() => void handleSavePersona()}
                  data-testid="persona-save-btn"
                >
                  保存 PUBLIC_PERSONA.md
                </Button>
                <Button
                  size="small"
                  disabled={personaAct.busy}
                  onClick={() => {
                    setEditingPersona(false);
                    setPersonaDraft(persona?.content ?? '');
                    setPersonaReason('');
                  }}
                >
                  取消
                </Button>
              </>
            )}
          </div>
        }
      >
        <Text className={s.hint}>
          对外发声与社交互动仅加载 PUBLIC_PERSONA.md 公开人设，与包含主人隐私的核心记忆物理隔离。
          {persona?.updated_at ? ` 上次更新：${formatTime(persona.updated_at)}` : ''}
        </Text>
        {personaErr && (
          <Text className={s.err} role="alert">
            读取公开人设失败：{personaErr}
          </Text>
        )}
        {personaAct.error && (
          <Text className={s.err} role="alert">
            保存公开人设失败：{personaAct.error}
          </Text>
        )}
        {personaSavedMsg && (
          <MessageBar intent="success" data-testid="persona-save-success">
            <MessageBarBody>{personaSavedMsg}</MessageBarBody>
          </MessageBar>
        )}
        {!persona && !personaErr && <Spinner size="tiny" label="正在读取 PUBLIC_PERSONA.md…" />}
        {persona && !editingPersona && (
          <pre className={s.personaView} data-testid="persona-content-view">
            <UntrustedText text={persona.content} multiline showNewlineMarkers={false} showWarnings={false} />
          </pre>
        )}
        {persona && editingPersona && (
          <div className={s.col} data-testid="persona-editor-box">
            <Field label={`PUBLIC_PERSONA.md 正文（${personaDraft.length} / 32768 字）`}>
              <Textarea
                className={s.personaEditor}
                rows={10}
                resize="vertical"
                aria-label="PUBLIC_PERSONA.md 内容"
                value={personaDraft}
                onChange={(_, d) => setPersonaDraft(d.value.slice(0, 32_768))}
              />
            </Field>
            <Field label="修改说明（可选，记入审计）">
              <Input
                aria-label="公开人设修改说明"
                placeholder="例如：补充 B 站互动语气边界"
                value={personaReason}
                onChange={(_, d) => setPersonaReason(d.value.slice(0, 200))}
              />
            </Field>
          </div>
        )}
      </Section>
    </div>
  );
}
