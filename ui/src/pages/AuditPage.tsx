import {
  Badge,
  Button,
  Card,
  Input,
  makeStyles,
  mergeClasses,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Select,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { AuditListResult } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalM },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  card: { padding: tokens.spacingHorizontalM, display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, overflowWrap: 'anywhere' },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
});

const PAGE_SIZE = 20;

/** M8-3 审计浏览页：展示 MAC 审计链头与完整性状态，支持按动作/结果筛选与翻页浏览。 */
export function AuditPage({ pageSize = PAGE_SIZE }: { pageSize?: number }) {
  const s = useStyles();
  const bridge = useBridge();

  const [actionFilter, setActionFilter] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState('');
  const [offset, setOffset] = useState(0);
  const [data, setData] = useState<AuditListResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [err, setErr] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const params: { limit: number; offset: number; action?: string; outcome?: string } = {
        limit: pageSize,
        offset,
      };
      if (actionFilter.trim()) params.action = actionFilter.trim().slice(0, 64);
      if (outcomeFilter) params.outcome = outcomeFilter;
      const res = await bridge.call('audit.list', params);
      setData(res);
      setErr(null);
    } catch (e) {
      setErr(describeError(e));
    } finally {
      setLoading(false);
    }
  }, [bridge, pageSize, offset, actionFilter, outcomeFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  const total = data?.total ?? 0;
  const hasPrev = offset > 0;
  const hasNext = offset + pageSize < total;

  return (
    <div className={s.col} data-testid="audit-page">
      <Section title="MAC 审计链状态" testId="audit-chain-section">
        {data ? (
          <>
            {!data.chain_intact && (
              <MessageBar intent="error" data-testid="audit-chain-broken-alert">
                <MessageBarBody>
                  <MessageBarTitle>审计链完整性异常</MessageBarTitle>
                  检测到审计哈希链断裂或校验未通过，Guard 已保护现场，请核查系统日志与机外见证记录。
                </MessageBarBody>
              </MessageBar>
            )}
            <KeyValues
              items={[
                [
                  '链路完整性',
                  <Badge
                    key="intact"
                    appearance="filled"
                    color={data.chain_intact ? 'success' : 'danger'}
                    data-testid="audit-chain-intact-badge"
                  >
                    {data.chain_intact ? '完整' : '异常'}
                  </Badge>,
                ],
                ['链头序号', <span key="seq" data-testid="audit-head-seq">#{data.chain_head_seq}</span>],
                [
                  '链头哈希',
                  <span key="hash" className={s.mono} data-testid="audit-head-hash">
                    <UntrustedText text={data.chain_head_hash} showWarnings={false} />
                  </span>,
                ],
              ]}
            />
          </>
        ) : loading ? (
          <Spinner size="tiny" label="正在读取审计链状态…" />
        ) : null}
      </Section>

      <Section
        title={`审计日志浏览（匹配 ${total} 条）`}
        testId="audit-list-section"
        actions={
          <div className={s.row}>
            <Input
              size="small"
              aria-label="按动作筛选"
              placeholder="动作名，如 mode_set"
              value={actionFilter}
              onChange={(_, d) => {
                setActionFilter(d.value.slice(0, 64));
                setOffset(0);
              }}
            />
            <Select
              size="small"
              aria-label="按结果筛选"
              value={outcomeFilter}
              onChange={(_, d) => {
                setOutcomeFilter(d.value);
                setOffset(0);
              }}
            >
              <option value="">全部结果</option>
              <option value="ok">成功 (ok)</option>
              <option value="denied">拒绝 (denied)</option>
              <option value="pending_card">待确认卡片 (pending_card)</option>
              <option value="error">错误 (error)</option>
            </Select>
            <Button size="small" onClick={() => void load()} disabled={loading}>
              刷新
            </Button>
          </div>
        }
      >
        {err && (
          <Text className={s.err} role="alert">
            读取审计日志失败：{err}
          </Text>
        )}
        {loading && !data && <Spinner label="正在读取审计日志…" />}
        {data && data.items.length === 0 && <Text className={s.hint}>没有符合筛选条件的审计记录。</Text>}
        {data && data.items.length > 0 && (
          <div className={s.col}>
            {data.items.map((item) => (
              <Card key={item.seq} className={s.card} data-testid={`audit-item-${item.seq}`}>
                <div className={s.row}>
                  <Text className={s.mono} weight="semibold">
                    #{item.seq}
                  </Text>
                  <Badge appearance="tint" color={item.outcome === 'ok' ? 'success' : item.outcome === 'denied' ? 'danger' : 'warning'}>
                    <UntrustedText text={item.outcome} showWarnings={false} />
                  </Badge>
                  <Text weight="semibold">
                    <UntrustedText text={item.action} />
                  </Text>
                  <Text size={200} className={s.hint}>
                    主体：<UntrustedText text={item.actor} showWarnings={false} /> · {formatTime(item.timestamp)}
                  </Text>
                </div>
                <Text size={200}>
                  <UntrustedText text={item.detail_summary} />
                </Text>
                <Text size={200} className={mergeClasses(s.hint, s.mono)}>
                  哈希：<UntrustedText text={item.entry_hash} showWarnings={false} />
                </Text>
              </Card>
            ))}
          </div>
        )}
        <div className={s.row} data-testid="audit-pagination">
          <Button size="small" disabled={!hasPrev || loading} onClick={() => setOffset((o) => Math.max(0, o - pageSize))}>
            上一页
          </Button>
          <Text size={200} className={s.hint}>
            第 {total === 0 ? 0 : offset + 1}–{Math.min(offset + pageSize, total)} 条 / 共 {total} 条
          </Text>
          <Button size="small" disabled={!hasNext || loading} onClick={() => setOffset((o) => o + pageSize)}>
            下一页
          </Button>
        </div>
      </Section>
    </div>
  );
}
