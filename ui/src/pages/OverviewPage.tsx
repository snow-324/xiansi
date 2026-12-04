import { useCallback, useEffect, useState } from 'react';
import {
  Badge,
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  makeStyles,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  MessageBarTitle,
  ProgressBar,
  Select,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import type { ActivityMode, Cycle, IntegrityVerifyResult, Overview, SpendThresholdName, VirtualDesktopStatus } from '../bridge/contract';
import { useAction, useBridge, useBridgeEvent } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { PermissionModePanel } from '../components/PermissionModePanel';
import {
  ACTIVITY_HINTS,
  ACTIVITY_LABELS,
  BREAKER_LABELS,
  CYCLE_STATUS_LABELS,
  formatTime,
  LIFE_LABELS,
  lockReasonLabel,
  THRESHOLD_LABELS,
  WAKE_SOURCE_LABELS,
  yuan,
} from '../format';
import { UntrustedText } from '../text/UntrustedText';
import type { PageName } from '../App';

const useStyles = makeStyles({
  grid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))',
    gap: tokens.spacingHorizontalM,
  },
  wide: { gridColumn: '1 / -1' },
  big: { fontSize: tokens.fontSizeBase500, fontWeight: tokens.fontWeightSemibold },
  hint: { color: tokens.colorNeutralForeground3 },
  meter: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXXS },
  meterHead: { display: 'flex', justifyContent: 'space-between', gap: tokens.spacingHorizontalS },
  list: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
  err: { color: tokens.colorPaletteRedForeground1 },
  mono: { fontFamily: tokens.fontFamilyMonospace, overflowWrap: 'anywhere' },
  zoneList: { margin: 0, paddingLeft: tokens.spacingHorizontalL, fontSize: tokens.fontSizeBase200 },
  msgList: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS, maxHeight: '320px', overflowY: 'auto' },
  msgItem: {
    padding: tokens.spacingHorizontalS,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground3,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalXXS,
  },
  msgHead: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
});

function pickCycleReply(c: Cycle): string | null {
  for (let i = c.steps.length - 1; i >= 0; i--) {
    const st = c.steps[i];
    if ((st.phase === 'act' || st.phase === 'reflect' || st.phase === 'sleep') && st.summary.trim()) {
      return st.summary;
    }
  }
  const last = c.steps[c.steps.length - 1];
  return last?.summary?.trim() ? last.summary : null;
}

export function OverviewPage({ overview, onOpen }: { overview: Overview | null; onOpen: (p: PageName) => void }) {
  const s = useStyles();
  const bridge = useBridge();
  const [vdStatus, setVdStatus] = useState<VirtualDesktopStatus | null>(null);
  const [recentCycles, setRecentCycles] = useState<Cycle[]>([]);

  const loadRecentCycles = useCallback(() => {
    if (!overview?.connections.core) {
      setRecentCycles([]);
      return;
    }
    void bridge
      .call('journal.list', { limit: 6 })
      .then((res) => setRecentCycles(res.cycles))
      .catch(() => {});
  }, [bridge, overview?.connections.core]);

  useEffect(() => {
    loadRecentCycles();
  }, [loadRecentCycles, overview?.generated_at]);

  useBridgeEvent('journal.appended', () => {
    loadRecentCycles();
  });

  useEffect(() => {
    if (!overview?.connections.guard) {
      setVdStatus(null);
      return;
    }
    let cancelled = false;
    void bridge
      .call('vd.status', {})
      .then((res) => {
        if (!cancelled) setVdStatus(res);
      })
      .catch(() => {
        if (!cancelled) setVdStatus(null);
      });
    return () => {
      cancelled = true;
    };
  }, [bridge, overview?.connections.guard, overview?.generated_at]);

  if (!overview) return <Spinner label="正在读取状态…" />;
  const o = overview;
  return (
    <div className={s.grid}>
      <AlertsAndBreakers o={o} onOpen={onOpen} />
      <Section
        title="最近对话与回复"
        testId="recent-messages-section"
        className={s.wide}
        actions={
          <Button size="small" onClick={() => onOpen('journal')}>
            查看完整日志
          </Button>
        }
      >
        {recentCycles.length === 0 ? (
          <Text size={200} className={s.hint}>
            还没有对话记录——在底部输入框发一句话，闲思的回复会实时显示在这里。
          </Text>
        ) : (
          <div className={s.msgList}>
            {recentCycles.map((c) => {
              const reply = pickCycleReply(c);
              return (
                <div key={c.cycle_id} className={s.msgItem} data-testid={`overview-msg-${c.cycle_id}`}>
                  <div className={s.msgHead}>
                    <Text size={200} className={s.hint}>
                      {formatTime(c.started_at)}
                    </Text>
                    <Badge size="small" appearance="tint" color={c.status === 'failed' ? 'danger' : c.status === 'running' ? 'brand' : 'success'}>
                      {CYCLE_STATUS_LABELS[c.status]}
                    </Badge>
                    <Text size={200} weight="semibold">
                      {WAKE_SOURCE_LABELS[c.wake_source]}
                    </Text>
                  </div>
                  {c.wake_detail && (
                    <Text size={200}>
                      <strong>{c.wake_source === 'user_command' ? '你：' : '唤醒：'}</strong>
                      <UntrustedText text={c.wake_detail} />
                    </Text>
                  )}
                  <Text>
                    <strong>闲思：</strong>
                    {reply ? <UntrustedText text={reply} multiline /> : <span className={s.hint}>（正在思考或无输出）</span>}
                  </Text>
                </div>
              );
            })}
          </div>
        )}
      </Section>
      <Section title="状态" testId="status-section">
        <span className={s.big} data-testid="life-state">
          {LIFE_LABELS[o.life.state]}
        </span>
        {o.life.state === 'yielding' && o.life.game_process && (
          <Text>
            命中的游戏进程：<UntrustedText text={o.life.game_process} path />
          </Text>
        )}
        {o.life.state === 'safe_mode' && o.life.safe_mode_reason && (
          <Text>
            原因：<UntrustedText text={o.life.safe_mode_reason} />
          </Text>
        )}
        <ActivityModeSelect mode={o.activity_mode} coreUp={o.connections.core} />
        <KeyValues
          items={[
            ['Guard', o.connections.guard ? '已连接' : '未连接'],
            ['大脑（Core）', o.connections.core ? '已连接' : '未运行'],
            ['语义审查', o.reviewer_configured ? '已配置' : '未配置（照样出卡片，只是没有审查意见）'],
          ]}
        />
      </Section>
      <Section title="下一个闹钟" testId="alarm-section">
        {o.next_alarm ? (
          <>
            <span className={s.big}>{formatTime(o.next_alarm.at)}</span>
            <Text>
              理由（大脑所写）：<UntrustedText text={o.next_alarm.reason} multiline />
            </Text>
          </>
        ) : (
          <Text className={s.hint}>
            {o.life.state === 'awake'
              ? '正醒着，这个周期结束时会定下一个闹钟。'
              : o.activity_mode === 'paused' || o.activity_mode === 'respond_only'
                ? '不自主唤醒（暂停或仅响应）。'
                : o.spend.autonomous_paused
                  ? '花费触顶，自主唤醒已暂停。'
                  : '没有闹钟。'}
          </Text>
        )}
      </Section>
      <Section title="花费" testId="spend-section" actions={<Button size="small" onClick={() => onOpen('settings')}>调整上限</Button>}>
        <Meter label="今日" used={o.spend.used.today_cny} name="daily" o={o} />
        <Meter label="本月" used={o.spend.used.month_cny} name="monthly" o={o} />
        <Meter label="最近 1 小时" used={o.spend.used.last_hour_cny} name="hourly" o={o} />
        <Text size={200} className={s.hint}>
          本月其中 Guard 语义审查 {yuan(o.spend.guard_review_month_cny)}
        </Text>
        {o.spend.override && (
          <Text size={200}>
            临时放行中：<UntrustedText text={o.spend.override.reason} />
            {o.spend.override.expires_at && `，到 ${formatTime(o.spend.override.expires_at)}`}
            {o.spend.override.extra_cny !== null && `，额外 ${yuan(o.spend.override.extra_cny)}`}
          </Text>
        )}
      </Section>
      <Section title="权限模式" testId="permission-section">
        <PermissionModePanel permission={o.permission} fullAccessWitnessGap={o.full_access_witness_gap} />
      </Section>
      <Section
        title="待确认卡片"
        actions={
          <Button size="small" appearance="primary" onClick={() => onOpen('cards')}>
            去处理
          </Button>
        }
      >
        <KeyValues
          items={[
            ['越权请求', `${o.pending.escalation} 张`],
            ['删除', `${o.pending.delete} 张`],
            ['预隔离', o.pre_quarantine ? '开（申请删除时先移进同卷隔离区）' : '关'],
          ]}
        />
      </Section>
      <Section
        title="安全与见证"
        testId="security-witness-section"
        actions={
          <Button size="small" onClick={() => onOpen('settings')}>
            配置见证与代理
          </Button>
        }
      >
        <KeyValues
          items={[
            [
              '审计链头',
              o.audit_head ? (
                <span className={s.mono} data-testid="audit-head">
                  #{o.audit_head.seq} · {o.audit_head.short_hash}
                </span>
              ) : (
                <span data-testid="audit-head">—</span>
              ),
            ],
            [
              '本机事件日志见证',
              o.witness ? (
                <span className={o.witness.forged_detected || o.witness.event_log !== 'ok' ? s.err : undefined} data-testid="event-log-witness-status">
                  {o.witness.event_log === 'ok' ? '正常' : `异常（${o.witness.event_log}）`}
                  {o.witness.forged_detected ? ' · 检测到伪造条目' : ''}
                </span>
              ) : (
                '—'
              ),
            ],
            [
              '机外 HTTPS 见证',
              o.witness ? (
                <span data-testid="remote-witness-status">
                  {o.witness.remote === 'ok'
                    ? '正常'
                    : o.witness.remote === 'failing'
                      ? '推送异常'
                      : '未配置'}
                  {o.witness.remote_last_ok_at ? ` · 最近成功 ${formatTime(o.witness.remote_last_ok_at)}` : ''}
                  {o.witness.pending_count > 0 ? ` · 待补发 ${o.witness.pending_count} 条` : ''}
                </span>
              ) : (
                '—'
              ),
            ],
            [
              'UAC 基线',
              o.uac_baseline ? (
                <span className={o.uac_baseline.compliant ? undefined : s.err} data-testid="uac-baseline-status">
                  {o.uac_baseline.compliant ? '已达标（始终通知 + 安全桌面）' : '未达标（请手动调至始终通知）'}
                </span>
              ) : (
                '—'
              ),
            ],
            [
              'Guard 显式代理',
              o.outbound_proxy?.configured && o.outbound_proxy.proxy_url ? (
                <UntrustedText text={o.outbound_proxy.proxy_url} path showWarnings={false} />
              ) : (
                '未配置（直连）'
              ),
            ],
          ]}
        />
      </Section>
      <Section
        title="虚拟桌面"
        testId="virtual-desktop-section"
        actions={
          <Button size="small" appearance={vdStatus?.active ? 'primary' : 'secondary'} onClick={() => onOpen('virtual_desktop')}>
            打开画中画
          </Button>
        }
      >
        <KeyValues
          items={[
            [
              '会话状态',
              <span data-testid="overview-vd-state">
                {!vdStatus || !vdStatus.active ? '未启动' : vdStatus.paused ? '已暂停（Guard 拦截中）' : '运行中'}
              </span>,
            ],
            [
              '当前窗口',
              vdStatus?.active && vdStatus.window_title ? (
                <UntrustedText text={vdStatus.window_title} />
              ) : vdStatus?.active && vdStatus.target_app ? (
                <UntrustedText text={vdStatus.target_app} path showWarnings={false} />
              ) : (
                '—'
              ),
            ],
          ]}
        />
      </Section>
    </div>
  );
}

function Meter({ label, used, name, o }: { label: string; used: number; name: SpendThresholdName; o: Overview }) {
  const s = useStyles();
  const t = o.spend.limits[name];
  const capped = o.spend.capped.includes(name);
  const ratio = t.enabled && t.limit_cny > 0 ? Math.min(1, used / t.limit_cny) : 0;
  return (
    <div className={s.meter} data-testid={`meter-${name}`}>
      <div className={s.meterHead}>
        <Text>
          {label} {yuan(used)}
        </Text>
        <Text className={capped ? s.err : s.hint}>
          {t.enabled ? `${THRESHOLD_LABELS[name]} ${yuan(t.limit_cny)}` : `${THRESHOLD_LABELS[name]}：已关闭`}
          {capped && '（已触顶）'}
        </Text>
      </div>
      {t.enabled && <ProgressBar value={ratio} color={capped ? 'error' : ratio >= 0.8 ? 'warning' : 'brand'} thickness="large" />}
    </div>
  );
}

function ActivityModeSelect({ mode, coreUp }: { mode: ActivityMode; coreUp: boolean }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  return (
    <div className={s.meter}>
      <Text size={200} className={s.hint}>
        活动模式（和权限模式是两个独立的开关）
      </Text>
      <Select
        value={mode}
        disabled={!coreUp || act.busy}
        aria-label="活动模式"
        onChange={(_, d) => void act.run(() => bridge.call('activity.set', { mode: d.value as ActivityMode }))}
      >
        {(Object.keys(ACTIVITY_LABELS) as ActivityMode[]).map((m) => (
          <option key={m} value={m}>
            {ACTIVITY_LABELS[m]}：{ACTIVITY_HINTS[m]}
          </option>
        ))}
      </Select>
      {act.error && (
        <Text size={200} className={s.err} role="alert">
          {act.error}
        </Text>
      )}
    </div>
  );
}

function AlertsAndBreakers({ o, onOpen }: { o: Overview; onOpen: (p: PageName) => void }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const [verify, setVerify] = useState<IntegrityVerifyResult | null>(null);
  const [baselineOpen, setBaselineOpen] = useState(false);

  const openBaselineModal = async () => {
    setBaselineOpen(true);
    const r = await act.run(() => bridge.call('integrity.verify', {}));
    if (r) setVerify(r);
  };

  const acceptFromModal = async () => {
    const r = await act.run(() => bridge.call('integrity.accept', {}));
    if (r) setBaselineOpen(false);
  };

  const hasForged = o.witness?.forged_detected === true;
  const hasUacIssue = o.uac_baseline != null && !o.uac_baseline.compliant;
  const hasServiceAlert = !!o.guard_service_alert;
  const hasWitnessGap = o.full_access_witness_gap === true;

  const items =
    o.breakers.length +
    o.alerts.length +
    (o.permission.integrity_locked ? 1 : 0) +
    (o.spend.capped.length > 0 ? 1 : 0) +
    (o.life.state === 'safe_mode' ? 1 : 0) +
    (hasForged ? 1 : 0) +
    (hasUacIssue ? 1 : 0) +
    (hasServiceAlert ? 1 : 0) +
    (hasWitnessGap ? 1 : 0);

  if (items === 0) return null;

  return (
    <div className={`${s.wide} ${s.list}`} data-testid="alerts">
      {hasServiceAlert && (
        <MessageBar intent="error" layout="multiline" data-testid="guard-service-alert">
          <MessageBarBody>
            <MessageBarTitle>Guard Windows 服务异常</MessageBarTitle>
            <UntrustedText text={o.guard_service_alert!} />
          </MessageBarBody>
        </MessageBar>
      )}
      {hasForged && (
        <MessageBar intent="error" layout="multiline" data-testid="forged-witness-alert">
          <MessageBarBody>
            <MessageBarTitle>安全警报：检测到伪造的事件日志见证条目</MessageBarTitle>
            Windows「应用程序」事件日志中出现未通过 Guard 服务独占 MAC 验签的伪造见证记录。真链头未被污染，但说明本机存在试图伪造或干扰审计见证的进程，请立即排查。
          </MessageBarBody>
        </MessageBar>
      )}
      {hasUacIssue && (
        <MessageBar intent="warning" layout="multiline" data-testid="uac-baseline-alert">
          <MessageBarBody>
            <MessageBarTitle>UAC 基线未达标：提权确认防护降级</MessageBarTitle>
            当前系统未启用「始终通知 + 安全桌面」，高敏提权确认窗口可能被同用户低权限进程干扰。请手动打开：<strong>控制面板 → 用户账户 → 更改用户账户控制设置</strong>，将滑块调至<strong>始终通知</strong>（Guard 绝不会擅自修改你的系统注册表）。
          </MessageBarBody>
        </MessageBar>
      )}
      {hasWitnessGap && (
        <MessageBar intent="warning" layout="multiline" data-testid="full-access-witness-gap">
          <MessageBarBody>
            <MessageBarTitle>全权限已开启，但尚未配置机外 HTTPS 见证</MessageBarTitle>
            当前仅依赖本机 Windows 事件日志见证；建议配置机外推送地址（Bark / Server酱 / ntfy）以防本机回滚。
          </MessageBarBody>
          <MessageBarActions>
            <Button size="small" onClick={() => onOpen('settings')}>
              去配置机外见证
            </Button>
          </MessageBarActions>
        </MessageBar>
      )}
      {o.life.state === 'safe_mode' && (
        <MessageBar intent="error">
          <MessageBarBody>
            <MessageBarTitle>安全模式</MessageBarTitle>
            大脑反复崩溃，现在只运行 Shell 和 Guard，不跑 AI。可以从托盘菜单「退出安全模式」。
          </MessageBarBody>
        </MessageBar>
      )}
      {o.permission.integrity_locked && (
        <MessageBar intent="error" layout="multiline" data-testid="integrity-lock-banner">
          <MessageBarBody>
            <MessageBarTitle>完整性锁定</MessageBarTitle>
            Guard 发现配置或审计记录对不上，已锁定所有工具调用。原因：{lockReasonLabel(o.permission.lock_reason)}（代码：
            <UntrustedText text={o.permission.lock_reason ?? '未知'} />）
            {verify && (
              <div>
                核对结果：审计 {verify.audit}
                {verify.intents ? `，意图 ${verify.intents}` : ''}，配置 {verify.config}
              </div>
            )}
            <div>核对配置基线并确认无误后，可解锁（服务模式下将弹出一次 Windows UAC 确认窗口）。</div>
          </MessageBarBody>
          <MessageBarActions>
            <Button onClick={() => void openBaselineModal()}>查看配置基线并确认解锁</Button>
            <Button onClick={() => void act.run(() => bridge.call('integrity.verify', {})).then((r) => r && setVerify(r))}>重新核对</Button>
            <Button appearance="primary" onClick={() => void act.run(() => bridge.call('integrity.accept', {}))}>
              接受当前配置并解锁
            </Button>
          </MessageBarActions>
        </MessageBar>
      )}
      {o.breakers.map((b) => (
        <MessageBar key={b.name} intent="error" layout="multiline">
          <MessageBarBody>
            <MessageBarTitle>熔断：{BREAKER_LABELS[b.name] ?? '未知熔断'}</MessageBarTitle>
            <KeyValues
              testId={`breaker-${b.name}`}
              items={[
                ['名字', <UntrustedText text={b.name} path showWarnings={false} data-testid="breaker-name" />],
                ['时间', <span data-testid="breaker-time">{b.tripped_at ? formatTime(b.tripped_at) : '（Guard 没有给出）'}</span>],
                ['原因', b.reason ? <UntrustedText text={b.reason} data-testid="breaker-reason" /> : <span data-testid="breaker-reason">（Guard 没有给出）</span>],
              ]}
            />
            熔断期间相关动作一律拒绝，复位后恢复。
          </MessageBarBody>
          <MessageBarActions>
            <Button onClick={() => void act.run(() => bridge.call('breakers.reset', { name: b.name }))}>复位</Button>
          </MessageBarActions>
        </MessageBar>
      ))}
      {o.spend.capped.length > 0 && (
        <MessageBar intent="warning">
          <MessageBarBody>
            <MessageBarTitle>花费触顶</MessageBarTitle>
            {o.spend.capped.map((c) => THRESHOLD_LABELS[c]).join('、')}已到。
            {o.spend.override ? '临时放行中，自主唤醒继续。' : '自主唤醒已暂停；你的指令照常执行（照常计费）。可以在「设置」里调高上限或临时放行。'}
          </MessageBarBody>
        </MessageBar>
      )}
      {o.alerts.map((a) => (
        <MessageBar
          key={a.id}
          intent={a.kind === 'free_zone_size_warning' ? 'info' : 'warning'}
          layout="multiline"
          data-testid={a.kind === 'free_zone_size_warning' ? 'free-zone-size-warning' : undefined}
        >
          <MessageBarBody>
            <MessageBarTitle>
              {ALERT_LABELS[a.kind] ?? a.kind} · {formatTime(a.at)}
            </MessageBarTitle>
            {a.kind === 'free_zone_size_warning' && (
              <div>自由区占用空间已超过 20 GB，建议在方便时整理或清理旧的实验文件（闲思不会擅自删除）。</div>
            )}
            <UntrustedText text={a.message} />
          </MessageBarBody>
          <MessageBarActions>
            <Button size="small" onClick={() => void act.run(() => bridge.call('alerts.ack', { alert_id: a.id }))}>
              知道了
            </Button>
          </MessageBarActions>
        </MessageBar>
      ))}
      {act.error && (
        <Text className={s.err} role="alert">
          {act.error}
        </Text>
      )}

      {baselineOpen && (
        <Dialog open modalType="alert" onOpenChange={(_, d) => !d.open && setBaselineOpen(false)}>
          <DialogSurface data-testid="integrity-baseline-dialog">
            <DialogBody>
              <DialogTitle>核对配置基线并确认解锁</DialogTitle>
              <DialogContent>
                <div className={s.list}>
                  {!verify && act.busy && <Spinner size="small" label="正在向 Guard 读取配置基线…" />}
                  {verify && (
                    <>
                      <KeyValues
                        items={[
                          ['锁定原因', `${lockReasonLabel(verify.lock_reason ?? o.permission.lock_reason)}（${verify.lock_reason ?? o.permission.lock_reason ?? '—'}）`],
                          ['审计 / 意图 / 配置', `${verify.audit} / ${verify.intents ?? 'ok'} / ${verify.config}`],
                          ['综合配置哈希', <span className={s.mono} data-testid="baseline-config-hash">{verify.config_hash ?? '—'}</span>],
                          verify.config_summary && ['自动规则数', String(verify.config_summary.auto_rules_count)],
                          verify.config_summary && ['审查模型', verify.config_summary.reviewer_configured ? '已配置' : '未配置'],
                          verify.config_summary && [
                            '机外见证',
                            verify.config_summary.witness_configured ? `已配置（${verify.config_summary.witness_mode}）` : '未配置',
                          ],
                          verify.config_summary && ['当前模式', verify.config_summary.mode === 'FullAccess' ? '全权限' : '沙箱'],
                        ]}
                      />
                      {verify.config_summary && (
                        <div>
                          <Text weight="semibold" size={200}>
                            分区路径摘要
                          </Text>
                          <ul className={s.zoneList}>
                            <li>
                              禁区（Z0）：{verify.config_summary.zones.forbidden.length > 0 ? <UntrustedText text={verify.config_summary.zones.forbidden.join('；')} path /> : '—'}
                            </li>
                            <li>
                              闲思自身路径：{verify.config_summary.zones.self_paths.length > 0 ? <UntrustedText text={verify.config_summary.zones.self_paths.join('；')} path /> : '—'}
                            </li>
                            <li>
                              只读区（Z1）：{verify.config_summary.zones.read_only.length > 0 ? <UntrustedText text={verify.config_summary.zones.read_only.join('；')} path /> : '—'}
                            </li>
                            <li>
                              托管区（Z2）：{verify.config_summary.zones.managed.length > 0 ? <UntrustedText text={verify.config_summary.zones.managed.join('；')} path /> : '—'}
                            </li>
                            <li>
                              自由区（Z3）：{verify.config_summary.zones.free.length > 0 ? <UntrustedText text={verify.config_summary.zones.free.join('；')} path /> : '—'}
                            </li>
                          </ul>
                        </div>
                      )}
                      <Text size={200} className={s.hint}>
                        点击确认后将登记当前配置基线并解锁；服务模式下将弹出一次 Windows UAC 确认窗口（Xiansi.Confirm）。
                      </Text>
                    </>
                  )}
                  {act.error && (
                    <Text size={200} className={s.err} role="alert">
                      {act.error}
                    </Text>
                  )}
                </div>
              </DialogContent>
              <DialogActions>
                <Button onClick={() => setBaselineOpen(false)}>取消</Button>
                <Button appearance="primary" disabled={act.busy} onClick={() => void acceptFromModal()}>
                  确认基线并解锁
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
    </div>
  );
}

const ALERT_LABELS: Record<string, string> = {
  card_reminder: '卡片 14 天没处理',
  breaker_tripped: '熔断',
  integrity: '完整性',
  recycle_unverified: '没能证实进了回收站',
  snapshot_purge_failed: '快照清理失败',
  free_zone_size_warning: '自由区容量提醒',
};
