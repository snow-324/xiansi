import {
  Badge,
  Button,
  Card,
  makeStyles,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { PageName } from '../App';
import type { Cycle, DeliverableCard, Overview, VirtualDesktopStatus } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { ACTIVITY_LABELS, CYCLE_STATUS_LABELS, formatTime, LIFE_LABELS, WAKE_SOURCE_LABELS } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: '24px' },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  grid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))',
    gap: '32px',
  },
  card: {
    padding: '14px 0 0 0',
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
    borderRadius: 0,
    boxShadow: 'none',
    border: 'none',
    borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: 'transparent',
  },
  item: {
    padding: '10px 0',
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
  },
  hint: { color: tokens.colorNeutralForeground3, fontVariantNumeric: 'tabular-nums' },
  err: { color: tokens.colorPaletteRedForeground1 },
});

/** M8-3 工作视图：整合当前运行态、近期思考/工具轨迹、虚拟桌面状态与自由区成果摘要，支持一键跳转详情页。 */
export function WorkspacePage({ overview, onOpen }: { overview: Overview | null; onOpen: (page: PageName) => void }) {
  const s = useStyles();
  const bridge = useBridge();
  const [cycles, setCycles] = useState<Cycle[] | null>(null);
  const [vdStatus, setVdStatus] = useState<VirtualDesktopStatus | null>(null);
  const [deliverables, setDeliverables] = useState<DeliverableCard[] | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setErr(null);
    const errors: string[] = [];
    const [jRes, vRes, dRes] = await Promise.allSettled([
      bridge.call('journal.list', { limit: 5 }),
      bridge.call('vd.status', {}),
      bridge.call('deliverables.list', { limit: 5 }),
    ]);

    if (jRes.status === 'fulfilled') setCycles(jRes.value.cycles);
    else errors.push(`思考轨迹：${describeError(jRes.reason)}`);

    if (vRes.status === 'fulfilled') setVdStatus(vRes.value);
    else errors.push(`虚拟桌面：${describeError(vRes.reason)}`);

    if (dRes.status === 'fulfilled') setDeliverables(dRes.value.deliverables);
    else errors.push(`成果摘要：${describeError(dRes.reason)}`);

    if (errors.length > 0) setErr(errors.join('；'));
    setLoading(false);
  }, [bridge]);

  useEffect(() => {
    void load();
  }, [load]);

  const pendingDeliverables = deliverables?.filter((d) => d.status === 'pending').length ?? 0;

  return (
    <div className={s.col} data-testid="workspace-page">
      <Section
        title="当前运行态"
        testId="workspace-runtime-section"
        actions={
          <div className={s.row}>
            <Button size="small" onClick={() => void load()} disabled={loading}>
              刷新工作视图
            </Button>
            <Button size="small" onClick={() => onOpen('memory')}>
              打开记忆管理
            </Button>
            <Button size="small" onClick={() => onOpen('audit')}>
              打开审计日志
            </Button>
          </div>
        }
      >
        {overview ? (
          <KeyValues
            items={[
              ['生命状态', LIFE_LABELS[overview.life.state]],
              ['活动模式', ACTIVITY_LABELS[overview.activity_mode]],
              ['权限模式', overview.permission.mode === 'FullAccess' ? '全权限' : '沙箱'],
              [
                '下一个闹钟',
                overview.next_alarm ? (
                  <>
                    {formatTime(overview.next_alarm.at)}（<UntrustedText text={overview.next_alarm.reason} />）
                  </>
                ) : (
                  '未设定'
                ),
              ],
              [
                '游戏让路状态',
                overview.life.game_process ? <UntrustedText text={`检测中：${overview.life.game_process}`} /> : '未检测到游戏',
              ],
            ]}
          />
        ) : (
          <Spinner size="tiny" label="正在读取运行态…" />
        )}
        {err && (
          <Text className={s.err} role="alert">
            部分模块加载失败：{err}
          </Text>
        )}
      </Section>

      <div className={s.grid}>
        <Card className={s.card} data-testid="workspace-vd-card">
          <div className={s.row}>
            <Text weight="semibold" size={400}>
              虚拟桌面状态
            </Text>
            {vdStatus && (
              <Badge appearance="tint" color={vdStatus.active ? (vdStatus.paused ? 'warning' : 'success') : 'subtle'}>
                {vdStatus.active ? (vdStatus.paused ? '已暂停' : '运行中') : '未启动'}
              </Badge>
            )}
          </div>
          {loading && !vdStatus ? (
            <Spinner size="tiny" />
          ) : vdStatus?.active ? (
            <>
              <Text size={200}>
                当前程序：<UntrustedText text={vdStatus.target_app ?? '未知'} />
              </Text>
              <Text size={200}>
                窗口标题：<UntrustedText text={vdStatus.window_title ?? '无标题'} />
              </Text>
              <Text size={200} className={s.hint}>
                已捕获帧数：{vdStatus.frame_count}
              </Text>
            </>
          ) : (
            <Text size={200} className={s.hint}>
              当前没有活跃的隐藏桌面会话。
            </Text>
          )}
          <div>
            <Button size="small" onClick={() => onOpen('virtual_desktop')}>
              查看虚拟桌面详情
            </Button>
          </div>
        </Card>

        <Card className={s.card} data-testid="workspace-deliverables-card">
          <div className={s.row}>
            <Text weight="semibold" size={400}>
              自由区成果摘要
            </Text>
            <Badge appearance="tint" color={pendingDeliverables > 0 ? 'warning' : 'informative'}>
              待交付 {pendingDeliverables}
            </Badge>
          </div>
          {loading && !deliverables ? (
            <Spinner size="tiny" />
          ) : deliverables && deliverables.length > 0 ? (
            deliverables.slice(0, 3).map((d) => (
              <div key={d.deliverable_id} className={s.item}>
                <div className={s.row}>
                  <Text weight="semibold" size={200}>
                    <UntrustedText text={d.title} />
                  </Text>
                  <Badge size="small" appearance="outline" color={d.status === 'pending' ? 'warning' : 'subtle'}>
                    {d.status}
                  </Badge>
                </div>
                <Text size={200} className={s.hint}>
                  <UntrustedText text={d.summary} showWarnings={false} />
                </Text>
              </div>
            ))
          ) : (
            <Text size={200} className={s.hint}>
              暂无自由区成果卡片。
            </Text>
          )}
          <div>
            <Button size="small" onClick={() => onOpen('deliverables')}>
              查看成果交付详情
            </Button>
          </div>
        </Card>
      </div>

      <Section
        title="近期思考与工具轨迹"
        testId="workspace-journal-section"
        actions={
          <Button size="small" onClick={() => onOpen('journal')}>
            查看完整思考日志
          </Button>
        }
      >
        {loading && !cycles ? (
          <Spinner size="tiny" label="正在读取思考轨迹…" />
        ) : cycles && cycles.length > 0 ? (
          <div className={s.col}>
            {cycles.map((c) => (
              <div key={c.cycle_id} className={s.item} data-testid={`workspace-cycle-${c.cycle_id}`}>
                <div className={s.row}>
                  <Badge appearance="tint" color={c.status === 'running' ? 'brand' : c.status === 'failed' ? 'danger' : 'success'}>
                    {CYCLE_STATUS_LABELS[c.status]}
                  </Badge>
                  <Text weight="semibold" size={200}>
                    {WAKE_SOURCE_LABELS[c.wake_source]}
                  </Text>
                  <Text size={200} className={s.hint}>
                    {formatTime(c.started_at)} · 工具调用 {c.tool_calls} 次
                  </Text>
                </div>
                {c.wake_detail && (
                  <Text size={200}>
                    <UntrustedText text={c.wake_detail} />
                  </Text>
                )}
              </div>
            ))}
          </div>
        ) : (
          <Text size={200} className={s.hint}>
            暂无近期思考记录。
          </Text>
        )}
      </Section>
    </div>
  );
}
