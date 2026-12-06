import {
  Button,
  makeStyles,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  MessageBarTitle,
  Spinner,
  Tab,
  TabList,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import type { BatchItemResult, Card, Decision } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useBridge, useBridgeEvent } from '../bridge/react';
import { CardView, isBiliVideoPublishCard, isQqFriendRequestCard, type CardHandlers } from '../components/CardViews';
import { Section } from '../components/Section';
import { cardStateLabel, formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalL },
  batch: {
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalM,
    padding: tokens.spacingHorizontalM,
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  batchHead: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalS, flexWrap: 'wrap' },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
  table: { width: '100%', borderCollapse: 'collapse', fontSize: tokens.fontSizeBase200, fontVariantNumeric: 'tabular-nums' },
  th: {
    textAlign: 'left',
    padding: `${tokens.spacingVerticalS} ${tokens.spacingHorizontalS}`,
    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
    color: tokens.colorNeutralForeground3,
    fontWeight: tokens.fontWeightSemibold,
  },
  td: {
    padding: `${tokens.spacingVerticalS} ${tokens.spacingHorizontalS}`,
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
    verticalAlign: 'top',
  },
});

const isOpen = (c: Card) => (c.kind === 'escalation' ? c.state === 'Pending' : c.state === 'Pending' || c.state === 'AwaitingPermanentConfirm');

const DECISION_LABELS: Record<string, string> = {
  Confirm: '确认',
  Reject: '拒绝',
  RequestPermanent: '申请永久删除',
  ConfirmPermanent: '确认永久删除',
  CancelPermanent: '取消永久删除',
  Restore: '放回原处',
};

/**
 * 待确认卡片。安全要点：
 * - 越权请求和删除分开展示；越权请求只能逐张批准（RT-05）。
 * - 「看过的卡片」= 你打开这个页面时已经在列表里的卡片，加上你在提示里点了「我已看过」的卡片。
 *   之后才加进来的卡片用虚线框标出，**批量确认和批量拒绝都不包含它们**；请求里显式带上看过的卡片号。
 * - 永久删除两步：第一步向 Guard 申请拿到确认码，第二步在醒目的面板里确认。
 */
export function CardsPage() {
  const s = useStyles();
  const bridge = useBridge();
  const [tab, setTab] = useState<'pending' | 'history'>('pending');
  const [cards, setCards] = useState<Card[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const seen = useRef<Set<string> | null>(null);
  // 只用来在「我已看过」之后触发重新渲染
  const [, setSeenVersion] = useState(0);
  const [nonces, setNonces] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [batchNote, setBatchNote] = useState<Record<string, string>>({});
  const qqReqIdByCard = useRef<Record<string, string>>({});

  const resolveQqRequestId = useCallback(
    async (c: Card): Promise<string> => {
      const direct = c.action?.request_id?.trim();
      if (direct) return direct;
      const cached = qqReqIdByCard.current[c.card_id];
      if (cached) return cached;
      const status = await bridge.call('qq.channel.status', {});
      for (const req of status.pending_friend_requests ?? []) {
        if (req.card_id) {
          qqReqIdByCard.current[req.card_id] = req.request_id;
        }
      }
      const byCard = qqReqIdByCard.current[c.card_id];
      if (byCard) return byCard;
      const byUser = (status.pending_friend_requests ?? []).find(
        (r) => c.action?.user_id !== undefined && c.action?.user_id !== null && String(r.user_id) === String(c.action.user_id),
      );
      if (byUser) {
        qqReqIdByCard.current[c.card_id] = byUser.request_id;
        return byUser.request_id;
      }
      throw new Error('找不到对应的 QQ 好友申请记录，可能已被处理或已过期');
    },
    [bridge],
  );

  const load = useCallback(async () => {
    try {
      const r = await bridge.call('cards.list', { limit: 500 });
      if (seen.current === null) seen.current = new Set(r.cards.map((c) => c.card_id));
      setCards(r.cards);
      setLoadError(null);
    } catch (e) {
      setLoadError(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void load();
  }, [load]);
  useBridgeEvent('cards.changed', () => void load());

  const isSeen = (id: string) => seen.current?.has(id) === true;
  const markSeen = (ids: string[]) => {
    for (const id of ids) seen.current?.add(id);
    setSeenVersion((v) => v + 1);
  };

  const open = useMemo(() => (cards ?? []).filter(isOpen), [cards]);
  const escalations = open.filter((c) => c.kind === 'escalation');
  const deletes = open.filter((c) => c.kind === 'delete');
  const unseen = open.filter((c) => !isSeen(c.card_id));
  const batches = useMemo(() => {
    const m = new Map<string, Card[]>();
    for (const c of deletes) {
      const k = c.batch_id ?? `__single_${c.card_id}`;
      m.set(k, [...(m.get(k) ?? []), c]);
    }
    return [...m.entries()];
  }, [deletes]);

  const act = async (card: Card, fn: () => Promise<unknown>) => {
    setBusy(card.card_id);
    setErrors((e) => ({ ...e, [card.card_id]: '' }));
    try {
      await fn();
    } catch (e) {
      setErrors((x) => ({ ...x, [card.card_id]: describeError(e) }));
    } finally {
      setBusy(null);
      await load();
    }
  };

  const handlers: CardHandlers = {
    confirm: (c) =>
      void act(c, async () => {
        if (isQqFriendRequestCard(c)) {
          const requestId = await resolveQqRequestId(c);
          await bridge.call('qq.channel.friend_request_decide', { request_id: requestId, approve: true });
          return;
        }
        if (isBiliVideoPublishCard(c)) {
          await bridge.call('bili.video.publish', {
            card_id: c.card_id,
            ...(c.action?.draft_id ? { draft_id: c.action.draft_id } : {}),
            action: 'approve',
          });
          return;
        }
        await bridge.call('cards.confirm', { card_id: c.card_id });
      }),
    reject: (c) =>
      void act(c, async () => {
        if (isQqFriendRequestCard(c)) {
          const requestId = await resolveQqRequestId(c);
          await bridge.call('qq.channel.friend_request_decide', { request_id: requestId, approve: false });
          return;
        }
        if (isBiliVideoPublishCard(c)) {
          await bridge.call('bili.video.publish', {
            card_id: c.card_id,
            ...(c.action?.draft_id ? { draft_id: c.action.draft_id } : {}),
            action: 'reject',
          });
          return;
        }
        await bridge.call('cards.reject', { card_id: c.card_id });
      }),
    restore: (c) => void act(c, () => bridge.call('cards.restore', { card_id: c.card_id })),
    requestPermanent: (c) =>
      void act(c, async () => {
        const r = await bridge.call('cards.confirm', { card_id: c.card_id, permanent: true });
        if (r.confirm_nonce) {
          const n = r.confirm_nonce;
          setNonces((x) => ({ ...x, [c.card_id]: n }));
        }
      }),
    confirmPermanent: (c) =>
      void act(c, async () => {
        const nonce = nonces[c.card_id];
        if (!nonce) throw new Error('没有确认码，请先取消再重新申请');
        await bridge.call('cards.confirm_permanent', { card_id: c.card_id, nonce });
        setNonces((x) => {
          const { [c.card_id]: _drop, ...rest } = x;
          return rest;
        });
      }),
    cancelPermanent: (c) =>
      void act(c, async () => {
        await bridge.call('cards.cancel_permanent', { card_id: c.card_id });
        setNonces((x) => {
          const { [c.card_id]: _drop, ...rest } = x;
          return rest;
        });
      }),
  };

  const runBatch = async (batchId: string, group: Card[], kind: 'confirm' | 'reject') => {
    // 只发你看过的、仍待确认的删除卡片（越权卡片本来就不在删除分组里）
    const ids = group.filter((c) => c.kind === 'delete' && c.state === 'Pending' && isSeen(c.card_id)).map((c) => c.card_id);
    if (ids.length === 0) return;
    setBusy(batchId);
    setBatchNote((n) => ({ ...n, [batchId]: '' }));
    try {
      const r = await bridge.call(kind === 'confirm' ? 'batches.confirm_all' : 'batches.reject_all', { batch_id: batchId, card_ids: ids });
      setBatchNote((n) => ({ ...n, [batchId]: summarize(ids, r.results, kind) }));
    } catch (e) {
      setBatchNote((n) => ({ ...n, [batchId]: `失败：${describeError(e)}` }));
    } finally {
      setBusy(null);
      await load();
    }
  };

  if (loadError && !cards) {
    return (
      <MessageBar intent="error">
        <MessageBarBody>读取卡片失败：{loadError}</MessageBarBody>
      </MessageBar>
    );
  }
  if (!cards) return <Spinner label="正在读取卡片…" />;

  return (
    <div className={s.col}>
      <TabList size="small" selectedValue={tab} onTabSelect={(_, d) => setTab(d.value as 'pending' | 'history')}>
        <Tab value="pending">待确认（{open.length}）</Tab>
        <Tab value="history">已处理与历史决定</Tab>
      </TabList>

      {tab === 'pending' && (
        <>
          {unseen.length > 0 && (
            <MessageBar intent="warning" layout="multiline" data-testid="unseen-banner">
              <MessageBarBody>
                <MessageBarTitle>有 {unseen.length} 张卡片是在你打开这个页面之后才加进来的</MessageBarTitle>
                它们用虚线框标出。批量确认和批量拒绝不会包含它们，看过之后再点「我已看过」。
              </MessageBarBody>
              <MessageBarActions>
                <Button onClick={() => markSeen(unseen.map((c) => c.card_id))}>我已看过新加入的卡片</Button>
              </MessageBarActions>
            </MessageBar>
          )}
          {loadError && <Text className={s.err}>刷新失败：{loadError}</Text>}

          <Section title={`越权请求（${escalations.length}）`} testId="escalation-section">
            <Text size={200} className={s.hint}>
              大脑想做超出分区权限的事。先看 Guard 列出的动作、路径和后果，最后才是大脑写的理由。只能逐张批准，批准只执行这一次。
            </Text>
            {escalations.length === 0 && <Text className={s.hint}>没有待批准的越权请求。</Text>}
            {escalations.map((c) => (
              <CardView key={c.card_id} card={c} handlers={handlers} busy={busy !== null} error={errors[c.card_id] || null} fresh={!isSeen(c.card_id)} />
            ))}
          </Section>

          <Section title={`删除（${deletes.length}）`} testId="delete-section">
            <Text size={200} className={s.hint}>
              确认后文件移进回收站，可以在回收站里还原。永久删除要两步确认。
            </Text>
            {deletes.length === 0 && <Text className={s.hint}>没有待确认的删除。</Text>}
            {batches.map(([key, group]) => {
              const batchId = key.startsWith('__single_') ? null : key;
              const seenPending = group.filter((c) => c.state === 'Pending' && isSeen(c.card_id));
              const fresh = group.filter((c) => !isSeen(c.card_id));
              return (
                <div key={key} className={s.batch} data-testid={batchId ? `batch-${batchId}` : undefined}>
                  {batchId && (
                    <div className={s.batchHead}>
                      <Text weight="semibold">批次 {batchId}</Text>
                      <Text size={200} className={s.hint}>
                        {group.length} 张
                      </Text>
                      <Button
                        appearance="primary"
                        size="small"
                        disabled={busy !== null || seenPending.length === 0}
                        onClick={() => void runBatch(batchId, group, 'confirm')}
                        data-testid={`batch-confirm-${batchId}`}
                      >
                        确认你看过的这 {seenPending.length} 张（移入回收站）
                      </Button>
                      <Button
                        size="small"
                        disabled={busy !== null || seenPending.length === 0}
                        onClick={() => void runBatch(batchId, group, 'reject')}
                        data-testid={`batch-reject-${batchId}`}
                      >
                        拒绝这 {seenPending.length} 张
                      </Button>
                    </div>
                  )}
                  {batchId && fresh.length > 0 && (
                    <Text size={200} className={s.err} data-testid={`batch-fresh-${batchId}`}>
                      这个批次在你打开页面之后又加进了 {fresh.length} 张卡片，批量操作不包含它们。
                    </Text>
                  )}
                  {batchId && batchNote[batchId] && (
                    <Text size={200} role="status" data-testid={`batch-note-${batchId}`}>
                      {batchNote[batchId]}
                    </Text>
                  )}
                  {group.map((c) => (
                    <CardView
                      key={c.card_id}
                      card={c}
                      handlers={handlers}
                      busy={busy !== null}
                      error={errors[c.card_id] || null}
                      fresh={!isSeen(c.card_id)}
                      nonce={nonces[c.card_id]}
                    />
                  ))}
                </div>
              );
            })}
          </Section>
        </>
      )}

      {tab === 'history' && <History cards={cards.filter((c) => !isOpen(c))} />}
    </div>
  );
}

function summarize(ids: string[], results: BatchItemResult[], kind: 'confirm' | 'reject'): string {
  const ok = results.filter((r) => r.ok).length;
  const failed = results.filter((r) => !r.ok);
  const returned = new Set(results.map((r) => r.card_id));
  const skipped = ids.filter((id) => !returned.has(id));
  const parts = [`${kind === 'confirm' ? '已移入回收站' : '已拒绝'} ${ok} 张`];
  if (failed.length > 0) parts.push(`失败 ${failed.length} 张（${failed.map((f) => `${f.card_id}: ${f.code}`).join('，')}）`);
  if (skipped.length > 0) parts.push(`跳过 ${skipped.length} 张（已不在这个批次或已处理）`);
  return parts.join('；') + '。';
}

function History({ cards }: { cards: Card[] }) {
  const s = useStyles();
  const bridge = useBridge();
  const [decisions, setDecisions] = useState<Decision[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    bridge
      .call('decisions.list', { limit: 200 })
      .then((r) => setDecisions(r.decisions))
      .catch((e: unknown) => setErr(describeError(e)));
  }, [bridge]);
  return (
    <>
      <Section title={`已处理的卡片（${cards.length}）`}>
        <Text size={200} className={s.hint}>
          已处理的卡片不能再改。进了回收站的文件，可以照回执在 Windows 回收站里还原。
        </Text>
        {cards.map((c) => (
          <CardView key={c.card_id} card={c} />
        ))}
      </Section>
      <Section title="历史决定" testId="decisions">
        {err && <Text className={s.err}>{err}</Text>}
        {!decisions && !err && <Spinner size="tiny" />}
        {decisions && (
          <table className={s.table}>
            <thead>
              <tr>
                <th className={s.th}>时间</th>
                <th className={s.th}>卡片</th>
                <th className={s.th}>决定</th>
                <th className={s.th}>谁做的</th>
                <th className={s.th}>结果</th>
              </tr>
            </thead>
            <tbody>
              {decisions.map((d) => (
                <tr key={d.id}>
                  <td className={s.td}>{formatTime(d.at)}</td>
                  <td className={s.td}>{d.card_id}</td>
                  <td className={s.td}>{DECISION_LABELS[d.decision] ?? d.decision}</td>
                  <td className={s.td}>
                    <UntrustedText text={actorLabel(d.actor)} />
                  </td>
                  <td className={s.td}>{typeof d.details?.state === 'string' ? cardStateLabel(d.details.state) : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Section>
    </>
  );
}

function actorLabel(a: string): string {
  if (a === 'shell') return '你（控制台）';
  if (a === 'shell:batch') return '你（批量）';
  if (a.startsWith('ticket:')) return `指令票据 ${a.slice(7)}`;
  if (a.startsWith('rule:')) return `自动规则 ${a.slice(5)}`;
  return a;
}
