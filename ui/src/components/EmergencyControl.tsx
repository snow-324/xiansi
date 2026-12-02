import { Button, makeStyles, Text, tokens, Tooltip } from '@fluentui/react-components';
import { Play20Regular, RecordStop20Filled } from '@fluentui/react-icons';
import { useState } from 'react';
import type { Overview } from '../bridge/contract';
import { useAction, useBridge } from '../bridge/react';

const useStyles = makeStyles({
  wrap: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalS, flexWrap: 'wrap' },
  stop: {
    backgroundColor: tokens.colorPaletteRedBackground3,
    color: tokens.colorNeutralForegroundOnBrand,
    fontWeight: tokens.fontWeightSemibold,
    ':hover': { backgroundColor: tokens.colorPaletteRedForeground1, color: tokens.colorNeutralForegroundOnBrand },
    ':hover:active': { backgroundColor: tokens.colorPaletteDarkRedBackground2, color: tokens.colorNeutralForegroundOnBrand },
  },
  stopped: { color: tokens.colorPaletteRedForeground1, fontWeight: tokens.fontWeightSemibold },
  err: { color: tokens.colorPaletteRedForeground1 },
});

/**
 * 紧急停止（始终可见）：点一次立即生效，不需要二次确认——停下来总是安全的。
 * 恢复是另一个按钮，只在已停止时出现，也不会自动打开全权限。
 */
export function EmergencyControl({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  const bridge = useBridge();
  const stop = useAction();
  const resume = useAction();
  const [result, setResult] = useState<string | null>(null);
  const stopped = overview?.permission.emergency_stopped === true;

  const onStop = async () => {
    const r = await stop.run(() => bridge.call('emergency.stop', {}));
    if (r) setResult(r.guard_ok ? null : 'Guard 没有确认切回沙箱，请检查 Guard 是否在运行；大脑已经收到停止通知。');
  };
  const onResume = async () => {
    const r = await resume.run(() => bridge.call('emergency.resume', {}));
    if (r) setResult(r.guard_ok ? null : 'Guard 没有确认解除紧急停止。');
  };

  return (
    <div className={s.wrap}>
      {stopped && (
        <Text className={s.stopped} role="status">
          已紧急停止
        </Text>
      )}
      {stopped && (
        <Tooltip content="大脑回到全自主、Guard 解除停止；权限模式仍是沙箱" relationship="description">
          <Button icon={<Play20Regular />} onClick={onResume} disabled={resume.busy}>
            恢复自主
          </Button>
        </Tooltip>
      )}
      <Tooltip content="立即：Guard 切回沙箱并停止执行越权动作，大脑结束当前周期并暂停。闹钟保留。" relationship="description">
        <Button className={s.stop} icon={<RecordStop20Filled />} onClick={onStop} data-testid="emergency-stop" aria-label="紧急停止">
          紧急停止
        </Button>
      </Tooltip>
      {(stop.error || resume.error || result) && (
        <Text size={200} className={s.err} role="alert">
          {stop.error ?? resume.error ?? result}
        </Text>
      )}
    </div>
  );
}
