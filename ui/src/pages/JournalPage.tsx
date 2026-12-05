import {
  Accordion,
  AccordionHeader,
  AccordionItem,
  AccordionPanel,
  Badge,
  Button,
  makeStyles,
  Select,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { Cycle, CycleStatus } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useBridge, useBridgeEvent } from '../bridge/react';
import { Section } from '../components/Section';
import { cleanReplyText, extractCycleReply } from '../conversation';
import { CYCLE_STATUS_LABELS, formatTime, PHASE_LABELS, toolLabel, WAKE_SOURCE_LABELS, yuan } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  bar: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  head: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap', minWidth: 0 },
  detail: { color: tokens.colorNeutralForeground2, minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '420px' },
  steps: { margin: 0, paddingLeft: tokens.spacingHorizontalXL, display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalS },
  phase: { fontWeight: tokens.fontWeightSemibold, marginRight: tokens.spacingHorizontalXS },
  time: { color: tokens.colorNeutralForeground3, fontSize: tokens.fontSizeBase200, marginRight: tokens.spacingHorizontalXS, fontVariantNumeric: 'tabular-nums' },
  replyStep: {
    marginTop: tokens.spacingVerticalXXS,
    padding: `${tokens.spacingVerticalS} ${tokens.spacingHorizontalM}`,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorBrandBackground2,
    border: `1px solid ${tokens.colorBrandStroke2}`,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalXXS,
  },
  replyHeader: {
    display: 'flex',
    alignItems: 'center',
    gap: tokens.spacingHorizontalXS,
  },
  replyParagraphs: {
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalXS,
  },
  replyParagraph: {
    margin: 0,
  },
  tool: {
    marginTop: '4px',
    padding: `${tokens.spacingVerticalXS} ${tokens.spacingHorizontalS}`,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground3,
    fontSize: tokens.fontSizeBase200,
  },
  hint: { color: tokens.colorNeutralForeground3, fontVariantNumeric: 'tabular-nums' },
  err: { color: tokens.colorPaletteRedForeground1 },
});

const STATUS_COLOR: Record<CycleStatus, 'brand' | 'success' | 'warning' | 'informative' | 'danger'> = {
  running: 'brand',
  completed: 'success',
  interrupted: 'warning',
  yielded: 'informative',
  failed: 'danger',
};

const PAGE = 20;

/** 思考日志：每个认知周期一条，展开看唤醒来源、每一步、工具调用、模型回复和定下的闹钟。大脑写的文字都按不可信文本显示。 */
export function JournalPage() {
  const s = useStyles();
  const bridge = useBridge();
  const [status, setStatus] = useState<CycleStatus | ''>('');
  const [cycles, setCycles] = useState<Cycle[] | null>(null);
  const [hasMore, setHasMore] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    try {
      const r = await bridge.call('journal.list', status ? { status, limit: PAGE } : { limit: PAGE });
      setCycles(r.cycles);
      setHasMore(r.has_more);
      setErr(null);
    } catch (e) {
      setErr(describeError(e));
    }
  }, [bridge, status]);

  useEffect(() => {
    void load();
  }, [load]);
  useBridgeEvent('journal.appended', () => void load());

  const more = async () => {
    const last = cycles?.[cycles.length - 1];
    if (!last) return;
    try {
      const r = await bridge.call('journal.list', { ...(status ? { status } : {}), limit: PAGE, before: last.cycle_id });
      setCycles((c) => [...(c ?? []), ...r.cycles]);
      setHasMore(r.has_more);
    } catch (e) {
      setErr(describeError(e));
    }
  };

  return (
    <Section
      title="思考日志"
      actions={
        <div className={s.bar}>
          <Select size="small" aria-label="按状态筛选" value={status} onChange={(_, d) => setStatus(d.value as CycleStatus | '')}>
            <option value="">全部状态</option>
            {(Object.keys(CYCLE_STATUS_LABELS) as CycleStatus[]).map((k) => (
              <option key={k} value={k}>
                {CYCLE_STATUS_LABELS[k]}
              </option>
            ))}
          </Select>
        </div>
      }
    >
      {err && <Text className={s.err}>读取失败：{err}</Text>}
      {!cycles && !err && <Spinner label="正在读取…" />}
      {cycles && cycles.length === 0 && <Text className={s.hint}>没有记录。</Text>}
      {cycles && cycles.length > 0 && (
        <Accordion multiple collapsible>
          {cycles.map((c) => {
            const reply = extractCycleReply(c);
            return (
              <AccordionItem key={c.cycle_id} value={c.cycle_id} data-testid={`cycle-${c.cycle_id}`}>
                <AccordionHeader>
                  <span className={s.head}>
                    <Text className={s.time}>{formatTime(c.started_at)}</Text>
                    <Badge appearance="tint" color={STATUS_COLOR[c.status]}>
                      {CYCLE_STATUS_LABELS[c.status]}
                    </Badge>
                    <Text weight="semibold">{WAKE_SOURCE_LABELS[c.wake_source]}</Text>
                    {reply?.isReplyPhase && (
                      <Badge size="small" appearance="tint" color="brand">
                        {PHASE_LABELS.reply}
                      </Badge>
                    )}
                    {c.wake_detail && (
                      <span className={s.detail}>
                        <UntrustedText text={c.wake_detail} showWarnings={false} />
                      </span>
                    )}
                    <Text size={200} className={s.hint}>
                      {c.tool_calls} 次工具调用 · {yuan(c.cost_cny)}
                    </Text>
                  </span>
                </AccordionHeader>
                <AccordionPanel>
                  <CycleDetail c={c} />
                </AccordionPanel>
              </AccordionItem>
            );
          })}
        </Accordion>
      )}
      {hasMore && (
        <Button size="small" onClick={() => void more()}>
          加载更早的
        </Button>
      )}
    </Section>
  );
}

function CycleDetail({ c }: { c: Cycle }) {
  const s = useStyles();
  return (
    <div>
      {c.wake_detail && (
        <Text block>
          {c.wake_source === 'user_command' ? '指令原文：' : '唤醒理由：'}
          <UntrustedText text={c.wake_detail} multiline />
        </Text>
      )}
      <Text block size={200} className={s.hint}>
        {formatTime(c.started_at)} — {c.ended_at ? formatTime(c.ended_at) : '进行中'} · 周期 {c.cycle_id}
      </Text>
      <ol className={s.steps}>
        {c.steps.map((st, i) => {
          const isReply = st.phase === 'reply';
          const displaySummary = isReply ? cleanReplyText(st.summary) || st.summary : st.summary;
          return (
            <li key={i}>
              {isReply ? (
                <div className={s.replyStep} data-testid="journal-reply-step">
                  <div className={s.replyHeader}>
                    <span className={s.time}>{formatTime(st.at).slice(11)}</span>
                    <Badge size="small" appearance="tint" color="brand">
                      {PHASE_LABELS.reply}
                    </Badge>
                  </div>
                  <div className={s.replyParagraphs}>
                    {displaySummary
                      .replace(/\r\n/g, '\n')
                      .split('\n')
                      .filter((line) => line.trim().length > 0)
                      .map((line, lineIdx) => (
                        <p key={lineIdx} className={s.replyParagraph}>
                          <UntrustedText text={line} />
                        </p>
                      ))}
                  </div>
                </div>
              ) : (
                <>
                  <span className={s.time}>{formatTime(st.at).slice(11)}</span>
                  <span className={s.phase}>{PHASE_LABELS[st.phase] ?? st.phase}</span>
                  <UntrustedText text={displaySummary} multiline />
                </>
              )}
              {st.tool_call && (
                <div className={s.tool}>
                  <strong>{toolLabel(st.tool_call.tool)}</strong>（{st.tool_call.tool}）{' '}
                  <UntrustedText text={st.tool_call.args_summary} path /> →{' '}
                  <Badge size="small" appearance="tint" color={st.tool_call.ok ? (st.tool_call.result_code === 'ok' ? 'success' : 'warning') : 'danger'}>
                    {st.tool_call.result_code}
                  </Badge>
                  {st.tool_call.result_summary && (
                    <>
                      {' '}
                      <UntrustedText text={st.tool_call.result_summary} />
                    </>
                  )}
                  {st.tool_call.card_id && <> · 卡片 {st.tool_call.card_id}</>}
                </div>
              )}
            </li>
          );
        })}
      </ol>
      <Text block>
        定下的闹钟：
        {c.alarm_set ? (
          <>
            {formatTime(c.alarm_set.at)}，理由：<UntrustedText text={c.alarm_set.reason} />
          </>
        ) : (
          '没有'
        )}
      </Text>
    </div>
  );
}
