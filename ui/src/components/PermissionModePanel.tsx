import {
  Button,
  Checkbox,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  Field,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Radio,
  RadioGroup,
  SpinButton,
  Text,
  tokens,
} from '@fluentui/react-components';
import { ShieldLock20Regular, ShieldDismiss20Regular } from '@fluentui/react-icons';
import { useEffect, useRef, useState } from 'react';
import { FULL_ACCESS_HOURS_MAX, FULL_ACCESS_HOURS_MIN, type PermissionStatus } from '../bridge/contract';
import { useAction, useBridge, useNow } from '../bridge/react';
import { formatRemaining, formatTime } from '../format';

const useStyles = makeStyles({
  box: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  row: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalM, flexWrap: 'wrap' },
  mode: { fontSize: tokens.fontSizeBase500, fontWeight: tokens.fontWeightSemibold },
  full: { color: tokens.colorPaletteDarkOrangeForeground1 },
  countdown: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase400,
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorPaletteDarkOrangeForeground1,
  },
  hint: { color: tokens.colorNeutralForeground3 },
  costs: {
    margin: 0,
    paddingLeft: tokens.spacingHorizontalXL,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalXS,
  },
  costBox: {
    padding: tokens.spacingHorizontalM,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorPaletteDarkOrangeBackground1,
    border: `1px solid ${tokens.colorPaletteDarkOrangeBorder1}`,
  },
  danger: {
    backgroundColor: tokens.colorPaletteDarkOrangeBackground3,
    color: tokens.colorNeutralForegroundOnBrand,
    ':hover': { backgroundColor: tokens.colorPaletteDarkOrangeForeground1, color: tokens.colorNeutralForegroundOnBrand },
  },
  err: { color: tokens.colorPaletteRedForeground1 },
});

/** 全权限模式的代价（总方案 5.6），打开前必须读到。 */
export const FULL_ACCESS_COSTS = [
  '沙箱模式下「绝不永久删除」由系统层面保证；全权限模式下只能靠规则分类器尽力拦截。它自己写个程序、在程序里删文件，而规则没扫出来时，Guard 看不出来。',
  '提示注入的后果更大：网页里藏的恶意指令，可能诱导它读取你的文件再发出去。凭据与隐私在这个模式下不受保护。',
  '它可以直接在你的账户下运行命令和程序（不提权），网络也不再限制。',
  '只有不可逆操作和系统级变更（永久删除、付款、装软件、改启动项和系统设置等）还会请你批准。',
];

export const FILE_HISTORY_ADVICE = '建议先打开 Windows「文件历史记录」，或者给重要目录做好备份。无人值守时用沙箱模式。';

/**
 * 权限模式切换：沙箱 ↔ 全权限。全权限可以「一直开着」，也可以「N 小时后自动回到沙箱」（显示倒计时）。
 * 切回沙箱一点就生效（总是安全的）；打开全权限先弹出代价说明，必须勾选「我已了解」。
 */
export function PermissionModePanel({
  permission,
  fullAccessWitnessGap,
  onChanged,
}: {
  permission: PermissionStatus;
  fullAccessWitnessGap?: boolean;
  onChanged?: () => void;
}) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const now = useNow(1000);
  const [open, setOpen] = useState(false);
  const [witnessGapFromSet, setWitnessGapFromSet] = useState(false);
  const full = permission.mode === 'FullAccess';
  const expiresAt = permission.expires_at ? new Date(permission.expires_at).getTime() : null;
  const remaining = expiresAt !== null ? expiresAt - now : null;

  // 倒计时走完：向 Guard 读一次（Guard 读取时会自己切回沙箱，见 ModeMachine.Tick）
  const refreshed = useRef<string | null>(null);
  useEffect(() => {
    if (full && remaining !== null && remaining <= 0 && refreshed.current !== permission.expires_at) {
      refreshed.current = permission.expires_at;
      void bridge
        .call('mode.get', {})
        .then(() => bridge.call('overview.get', {}))
        .then(() => onChanged?.())
        .catch(() => undefined);
    }
  }, [full, remaining, permission.expires_at, bridge, onChanged]);

  const toSandbox = () => act.run(() => bridge.call('mode.set', { mode: 'sandbox' })).then(() => onChanged?.());
  const blocked = permission.emergency_stopped ? '紧急停止中，恢复之后才能打开全权限。' : permission.integrity_locked ? '完整性锁定中，不能打开全权限。' : null;

  return (
    <div className={s.box} data-testid="permission-panel">
      <div className={s.row}>
        <span className={`${s.mode} ${full ? s.full : ''}`}>{full ? '全权限模式' : '沙箱模式'}</span>
        {full && remaining !== null && (
          <span className={s.countdown} role="timer" aria-label="自动回到沙箱倒计时" data-testid="full-access-countdown">
            {formatRemaining(remaining)} 后自动回到沙箱
          </span>
        )}
        {full && expiresAt === null && <Text className={s.full}>一直开着（不会自动回到沙箱）</Text>}
      </div>
      {full && expiresAt !== null && <Text size={200} className={s.hint}>到 {formatTime(permission.expires_at)} 回到沙箱</Text>}
      <Text size={200} className={s.hint}>
        {full
          ? '它可以读写你账户能访问的地方（闲思自身文件除外）、直接运行命令。不可逆操作和系统级变更仍要你批准。'
          : '默认模式：按分区行事，代码只在容器里跑，删除和越权动作都出卡片请你确认。'}
      </Text>
      <div className={s.row}>
        {full ? (
          <Button appearance="primary" icon={<ShieldLock20Regular />} onClick={toSandbox} disabled={act.busy}>
            切回沙箱
          </Button>
        ) : (
          <Button className={s.danger} icon={<ShieldDismiss20Regular />} onClick={() => setOpen(true)} disabled={act.busy || blocked !== null}>
            打开全权限…
          </Button>
        )}
        {blocked && !full && <Text size={200} className={s.hint}>{blocked}</Text>}
        {act.error && (
          <Text size={200} className={s.err} role="alert">
            {act.error}
          </Text>
        )}
      </div>
      {full && (fullAccessWitnessGap || witnessGapFromSet) && (
        <MessageBar intent="warning" data-testid="witness-gap-warning">
          <MessageBarBody>
            <MessageBarTitle>未配置机外 HTTPS 见证</MessageBarTitle>
            全权限已开启，但尚未配置机外独立见证地址，建议在「设置」中补齐以增强防回滚取证能力。
          </MessageBarBody>
        </MessageBar>
      )}
      {open && (
        <FullAccessDialog
          onClose={() => setOpen(false)}
          onDone={(warnings) => {
            setWitnessGapFromSet(warnings.includes('remote_witness_not_configured'));
            onChanged?.();
          }}
        />
      )}
    </div>
  );
}

function FullAccessDialog({ onClose, onDone }: { onClose: () => void; onDone: (warnings: string[]) => void }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const [duration, setDuration] = useState<'hours' | 'always'>('hours');
  const [hours, setHours] = useState(2);
  const [ack, setAck] = useState(false);
  const validHours = Number.isInteger(hours) && hours >= FULL_ACCESS_HOURS_MIN && hours <= FULL_ACCESS_HOURS_MAX;

  const confirm = async () => {
    const r = await act.run(() =>
      bridge.call('mode.set', duration === 'hours' ? { mode: 'full_access', hours } : { mode: 'full_access' }),
    );
    if (r) {
      onDone(r.warnings ?? []);
      onClose();
    }
  };

  return (
    <Dialog open modalType="alert" onOpenChange={(_, d) => !d.open && onClose()}>
      <DialogSurface aria-describedby="full-access-costs">
        <DialogBody>
          <DialogTitle>打开全权限模式前，请先读完代价</DialogTitle>
          <DialogContent>
            <div className={s.box}>
              <div className={s.costBox} id="full-access-costs">
                <ul className={s.costs}>
                  {FULL_ACCESS_COSTS.map((c) => (
                    <li key={c}>{c}</li>
                  ))}
                  <li>
                    <strong>{FILE_HISTORY_ADVICE}</strong>
                  </li>
                </ul>
              </div>
              <Field label="开多久">
                <RadioGroup value={duration} onChange={(_, d) => setDuration(d.value as 'hours' | 'always')}>
                  <Radio value="hours" label="一段时间后自动回到沙箱（推荐）" />
                  <Radio value="always" label="一直开着，直到我手动切回" />
                </RadioGroup>
              </Field>
              {duration === 'hours' && (
                <Field
                  label="小时数"
                  validationState={validHours ? 'none' : 'error'}
                  validationMessage={validHours ? undefined : `请输入 ${FULL_ACCESS_HOURS_MIN}–${FULL_ACCESS_HOURS_MAX} 的整数`}
                >
                  <SpinButton
                    value={hours}
                    min={FULL_ACCESS_HOURS_MIN}
                    max={FULL_ACCESS_HOURS_MAX}
                    onChange={(_, d) => {
                      const v = d.value ?? (d.displayValue !== undefined ? Number.parseInt(d.displayValue, 10) : NaN);
                      setHours(Number.isFinite(v) ? (v as number) : NaN);
                    }}
                    aria-label="自动回到沙箱的小时数"
                  />
                </Field>
              )}
              <Text size={200} className={s.hint} data-testid="uac-confirm-hint">
                提示：点击打开或延长全权限后，将弹出一次 Windows UAC 确认窗口，由你本人核对后生效。
              </Text>
              <Checkbox checked={ack} onChange={(_, d) => setAck(d.checked === true)} label="我已了解上面的代价" />
              {act.error && (
                <Text className={s.err} role="alert">
                  {act.error}
                </Text>
              )}
            </div>
          </DialogContent>
          <DialogActions>
            <Button onClick={onClose}>取消，保持沙箱</Button>
            <Button className={s.danger} onClick={confirm} disabled={!ack || act.busy || (duration === 'hours' && !validHours)}>
              {duration === 'hours' && validHours ? `打开全权限（${hours} 小时后回到沙箱）` : '打开全权限（一直开着）'}
            </Button>
          </DialogActions>
        </DialogBody>
      </DialogSurface>
    </Dialog>
  );
}
