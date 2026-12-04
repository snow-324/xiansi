import {
  Badge,
  Button,
  Card,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Spinner,
  Tab,
  TabList,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { DeliverableCard, DeliverableStatus } from '../bridge/contract';
import { BridgeError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { formatBytes, formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  card: { padding: tokens.spacingHorizontalM, display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  fileList: {
    margin: 0,
    paddingLeft: '18px',
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalXS,
  },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200 },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
});

const STATUS_LABELS: Record<DeliverableStatus, string> = {
  pending: '待交付',
  delivered: '已交付',
  rejected: '已拒绝',
  invalidated: '已作废',
};

const STATUS_COLORS: Record<DeliverableStatus, 'warning' | 'success' | 'subtle' | 'danger'> = {
  pending: 'warning',
  delivered: 'success',
  rejected: 'subtle',
  invalidated: 'danger',
};

type FilterTab = 'all' | DeliverableStatus;

export function DeliverablesPanel() {
  const s = useStyles();
  const bridge = useBridge();
  const [filter, setFilter] = useState<FilterTab>('all');
  const [cards, setCards] = useState<DeliverableCard[]>([]);
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [cardErrors, setCardErrors] = useState<Record<string, string>>({});

  const refresh = useCallback(async () => {
    setLoading(true);
    setLoadErr(null);
    try {
      const res = await bridge.call('deliverables.list', filter === 'all' ? { limit: 50 } : { status: filter, limit: 50 });
      setCards(res.deliverables);
    } catch (e) {
      setLoadErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [bridge, filter]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const handleApprove = async (id: string) => {
    setBusyId(id);
    setCardErrors((prev) => {
      const next = { ...prev };
      delete next[id];
      return next;
    });
    try {
      await bridge.call('deliverables.approve', { deliverable_id: id });
      await refresh();
    } catch (e) {
      const code = e instanceof BridgeError ? e.code : '';
      const msg =
        code === 'source_tampered' || code === 'invalidated'
          ? '文件在审批前已变动，卡片已作废（未复制任何文件）。'
          : e instanceof Error
            ? e.message
            : String(e);
      setCardErrors((prev) => ({ ...prev, [id]: msg }));
      await refresh();
    } finally {
      setBusyId(null);
    }
  };

  const handleReject = async (id: string) => {
    setBusyId(id);
    try {
      await bridge.call('deliverables.reject', { deliverable_id: id, reason: '用户在控制台拒绝交付' });
      await refresh();
    } catch (e) {
      setCardErrors((prev) => ({ ...prev, [id]: e instanceof Error ? e.message : String(e) }));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <Section title="成果交付卡片" testId="deliverables-panel">
      <div className={s.row}>
        <TabList selectedValue={filter} onTabSelect={(_, d) => setFilter(d.value as FilterTab)} aria-label="成果状态筛选">
          <Tab value="all">全部</Tab>
          <Tab value="pending">待交付</Tab>
          <Tab value="delivered">已交付</Tab>
          <Tab value="invalidated">已作废</Tab>
          <Tab value="rejected">已拒绝</Tab>
        </TabList>
        <Button size="small" onClick={() => void refresh()} disabled={loading}>
          刷新
        </Button>
      </div>

      {loadErr && (
        <MessageBar intent="error">
          <MessageBarBody>读取成果卡片失败：{loadErr}</MessageBarBody>
        </MessageBar>
      )}
      {loading && <Spinner size="small" label="正在读取成果卡片…" />}
      {!loading && cards.length === 0 && (
        <Text size={200} className={s.hint}>
          当前没有符合条件的成果卡片。
        </Text>
      )}

      <div className={s.col}>
        {cards.map((c) => {
          const isBusy = busyId === c.deliverable_id;
          const errMsg = cardErrors[c.deliverable_id];
          return (
            <Card key={c.deliverable_id} className={s.card} data-testid={`deliverable-${c.deliverable_id}`}>
              <div className={s.row}>
                <Badge appearance="tint" color={STATUS_COLORS[c.status]} data-testid="deliverable-status">
                  {STATUS_LABELS[c.status]}
                </Badge>
                {c.tainted && (
                  <Badge appearance="filled" color="warning" data-testid="deliverable-tainted-badge">
                    来源受污染
                  </Badge>
                )}
                <Text weight="semibold" size={400}>
                  <UntrustedText text={c.title} />
                </Text>
                <Text size={200} className={s.hint}>
                  {formatTime(c.created_at)}
                </Text>
              </div>

              <Text>
                <UntrustedText text={c.summary} />
              </Text>

              {c.tainted && (
                <MessageBar intent="warning" layout="multiline" data-testid="deliverable-taint-warning">
                  <MessageBarBody>
                    <MessageBarTitle>受污染来源提醒</MessageBarTitle>
                    <UntrustedText
                      text={c.taint_warning ?? '注意：本成果产出周期曾接触外部不可信内容（已标污），请在批准交付前核对文件内容。'}
                    />
                  </MessageBarBody>
                </MessageBar>
              )}

              {c.status === 'invalidated' && (
                <MessageBar intent="error" layout="multiline" data-testid="deliverable-invalidated-banner">
                  <MessageBarBody>
                    <MessageBarTitle>文件在审批前已变动，卡片已作废</MessageBarTitle>
                    <UntrustedText text={c.resolution_reason ?? 'SHA-256 校验不一致，已拒绝复制。'} />
                  </MessageBarBody>
                </MessageBar>
              )}

              {errMsg && c.status !== 'invalidated' && (
                <MessageBar intent="error" layout="multiline" data-testid="deliverable-error-banner">
                  <MessageBarBody>{errMsg}</MessageBarBody>
                </MessageBar>
              )}

              <KeyValues
                items={[
                  ['目标子目录', c.target_subdir ? <UntrustedText text={c.target_subdir} path /> : '（直接放进 桌面\\闲思成果）'],
                  ['来源周期', c.source_cycle_id ?? '—'],
                ]}
              />

              <div>
                <Text weight="semibold" size={200}>
                  源文件清单（共 {c.items.length} 个）
                </Text>
                <ul className={s.fileList}>
                  {c.items.map((it, idx) => (
                    <li key={`${c.deliverable_id}-${idx}`} data-testid="deliverable-file-item">
                      <UntrustedText text={it.relative_path} path /> · {formatBytes(it.size_bytes)} ·{' '}
                      <span className={s.mono}>SHA-256: {it.sha256.slice(0, 12)}</span>
                      {it.delivered_path && (
                        <>
                          {' → '}
                          <UntrustedText text={it.delivered_path} path />
                        </>
                      )}
                    </li>
                  ))}
                </ul>
              </div>

              {c.status === 'pending' && (
                <div className={s.row}>
                  <Button appearance="primary" disabled={isBusy} onClick={() => void handleApprove(c.deliverable_id)}>
                    同意交付（不覆盖复制到桌面\闲思成果）
                  </Button>
                  <Button disabled={isBusy} onClick={() => void handleReject(c.deliverable_id)}>
                    拒绝
                  </Button>
                </div>
              )}
            </Card>
          );
        })}
      </div>
    </Section>
  );
}
