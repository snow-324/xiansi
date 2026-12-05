import { Button, makeStyles, Select, Text, tokens } from '@fluentui/react-components';
import { Beaker16Regular } from '@fluentui/react-icons';
import { useState } from 'react';
import { useBridge } from '../bridge/react';
import type { MockBridge } from '../bridge/mock';
import { SCENARIOS, type ScenarioName } from '../bridge/scenarios';

const useStyles = makeStyles({
  wrap: {
    position: 'relative',
    display: 'flex',
    justifyContent: 'center',
  },
  railBtn: {
    width: '40px',
    height: '32px',
    borderRadius: '6px',
    border: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground3,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    cursor: 'pointer',
    transitionProperty: 'color, background-color',
    transitionDuration: '140ms',
    ':hover': {
      color: tokens.colorNeutralForeground1,
      backgroundColor: tokens.colorNeutralBackground3,
    },
  },
  popover: {
    position: 'fixed',
    left: '68px',
    bottom: '12px',
    zIndex: 50,
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
    padding: '12px',
    borderRadius: '10px',
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke1}`,
    boxShadow: tokens.shadow28,
    minWidth: '230px',
  },
  head: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '8px',
  },
  label: {
    color: tokens.colorNeutralForeground3,
    fontSize: '11px',
  },
});

/** 仅在开发 / 演示构建中挂在左侧导轨底部的轻量场景切换器，不占用主画布空间。 */
export default function DevToolbar() {
  const s = useStyles();
  const bridge = useBridge() as MockBridge;
  const [scenario, setScenario] = useState<ScenarioName>(bridge.scenario);
  const [open, setOpen] = useState(false);

  return (
    <div className={s.wrap} data-testid="dev-toolbar">
      <button
        type="button"
        className={s.railBtn}
        title="开发演示场景"
        aria-label="开发演示场景"
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
      >
        <Beaker16Regular />
      </button>

      {open && (
        <div className={s.popover} role="dialog" aria-label="演示场景切换">
          <div className={s.head}>
            <Text className={s.label}>开发演示（本地模拟数据）</Text>
            <Button size="small" appearance="subtle" onClick={() => setOpen(false)}>
              关闭
            </Button>
          </div>
          <Select
            size="small"
            aria-label="切换演示场景"
            value={scenario}
            onChange={(_, d) => {
              const next = d.value as ScenarioName;
              setScenario(next);
              bridge.setScenario(next);
            }}
          >
            {(Object.entries(SCENARIOS) as Array<[ScenarioName, string]>).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </Select>
          <Button size="small" appearance="subtle" onClick={() => bridge.simulateNewCards()}>
            模拟迟到卡片（RT-05）
          </Button>
          <Button
            size="small"
            appearance="subtle"
            onClick={() => bridge.simulateNotice('安全模式测试通知：演示推送消息。', 'warning')}
          >
            发一条测试通知
          </Button>
        </div>
      )}
    </div>
  );
}
