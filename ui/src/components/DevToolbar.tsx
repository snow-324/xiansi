import { Button, makeStyles, Select, Text, tokens } from '@fluentui/react-components';
import { useBridge } from '../bridge/react';
import type { MockBridge } from '../bridge/mock';
import { SCENARIOS, type ScenarioName } from '../bridge/scenarios';

const useStyles = makeStyles({
  bar: {
    display: 'flex',
    gap: tokens.spacingHorizontalS,
    alignItems: 'center',
    flexWrap: 'wrap',
    padding: `${tokens.spacingVerticalXS} ${tokens.spacingHorizontalL}`,
    backgroundColor: tokens.colorNeutralBackground4,
    borderBottom: `1px dashed ${tokens.colorNeutralStroke1}`,
  },
});

/** 只在模拟桥接下出现：切换场景、模拟「批次里新加卡片」、模拟 Shell 提示。 */
export default function DevToolbar() {
  const s = useStyles();
  const bridge = useBridge();
  if (bridge.kind !== 'mock') return null;
  const mock = bridge as MockBridge;
  return (
    <div className={s.bar} data-testid="dev-toolbar">
      <Text size={200} weight="semibold">
        模拟桥接
      </Text>
      <Select
        size="small"
        aria-label="模拟场景"
        defaultValue={mock.scenario}
        onChange={(_, d) => {
          const name = d.value as ScenarioName;
          mock.setScenario(name);
          const url = new URL(window.location.href);
          url.searchParams.set('scenario', name);
          window.history.replaceState(null, '', url);
        }}
      >
        {(Object.keys(SCENARIOS) as ScenarioName[]).map((k) => (
          <option key={k} value={k}>
            {SCENARIOS[k]}
          </option>
        ))}
      </Select>
      <Button size="small" onClick={() => mock.simulateNewCards()}>
        模拟：批次里新加卡片（RT-05）
      </Button>
      <Button size="small" onClick={() => mock.simulateNotice('安全警告：审批管道的对端不是 Guard，已拒绝连接。', 'error')}>
        模拟：Shell 提示
      </Button>
    </div>
  );
}
