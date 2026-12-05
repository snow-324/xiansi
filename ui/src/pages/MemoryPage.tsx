import {
  Badge,
  Button,
  Card,
  Field,
  Input,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Select,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { MemoryHistoryItem, MemoryItem, MemoryLayer } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useAction, useBridge } from '../bridge/react';
import { Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';
import { StagedMemorySection } from './StagedMemorySection';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: '16px' },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  card: {
    padding: '12px 0',
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
    borderRadius: 0,
    boxShadow: 'none',
    backgroundColor: 'transparent',
    border: 'none',
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
  },
  confirmBox: {
    padding: '16px',
    borderRadius: '12px',
    border: `1px solid ${tokens.colorPaletteYellowBorder2}`,
    backgroundColor: tokens.colorPaletteYellowBackground1,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalS,
  },
  mono: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, fontVariantNumeric: 'tabular-nums' },
  hint: { color: tokens.colorNeutralForeground3, fontVariantNumeric: 'tabular-nums' },
  err: { color: tokens.colorPaletteRedForeground1 },
  ok: { color: tokens.colorPaletteGreenForeground1 },
});

const LAYER_LABELS: Record<MemoryLayer, string> = {
  core: '核心记忆',
  episodic: '情景记忆',
  semantic: '语义记忆',
};

const LAYER_COLORS: Record<MemoryLayer, 'brand' | 'informative' | 'subtle'> = {
  core: 'brand',
  episodic: 'informative',
  semantic: 'subtle',
};

/** M8-3 记忆管理与回滚页：按层级、污点与关键词浏览记忆，并支持 CoreMemoryGitStore 二次确认一键回滚。 */
export function MemoryPage() {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();

  const [layer, setLayer] = useState<'' | MemoryLayer>('');
  const [taintFilter, setTaintFilter] = useState<'all' | 'tainted' | 'clean'>('all');
  const [query, setQuery] = useState('');
  const [items, setItems] = useState<MemoryItem[] | null>(null);
  const [total, setTotal] = useState(0);
  const [listErr, setListErr] = useState<string | null>(null);

  const [currentCommit, setCurrentCommit] = useState<string | null>(null);
  const [history, setHistory] = useState<MemoryHistoryItem[] | null>(null);
  const [histErr, setHistErr] = useState<string | null>(null);

  const [confirmCommit, setConfirmCommit] = useState<MemoryHistoryItem | null>(null);
  const [rollbackReason, setRollbackReason] = useState('');
  const [rollbackOk, setRollbackOk] = useState<string | null>(null);

  const loadMemories = useCallback(async () => {
    try {
      const params: { layer?: MemoryLayer; tainted?: boolean; query?: string; limit: number; offset: number } = {
        limit: 50,
        offset: 0,
      };
      if (layer) params.layer = layer;
      if (taintFilter === 'tainted') params.tainted = true;
      if (taintFilter === 'clean') params.tainted = false;
      if (query.trim()) params.query = query.trim().slice(0, 200);
      const res = await bridge.call('memory.list', params);
      setItems(res.items);
      setTotal(res.total);
      setListErr(null);
    } catch (e) {
      setListErr(describeError(e));
    }
  }, [bridge, layer, taintFilter, query]);

  const loadHistory = useCallback(async () => {
    try {
      const res = await bridge.call('memory.history', { limit: 20 });
      setCurrentCommit(res.current_commit);
      setHistory(res.items);
      setHistErr(null);
    } catch (e) {
      setHistErr(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void loadMemories();
  }, [loadMemories]);

  useEffect(() => {
    void loadHistory();
  }, [loadHistory]);

  const handleConfirmRollback = async () => {
    if (!confirmCommit) return;
    setRollbackOk(null);
    const res = await act.run(() =>
      bridge.call(
        'memory.rollback',
        rollbackReason.trim()
          ? { commit: confirmCommit.commit, reason: rollbackReason.trim().slice(0, 200) }
          : { commit: confirmCommit.commit },
      ),
    );
    if (res) {
      setRollbackOk(`已安全回滚至 ${res.rolled_back_to.slice(0, 7)}（新提交 ${res.new_commit.slice(0, 7)}）`);
      setConfirmCommit(null);
      setRollbackReason('');
      await Promise.all([loadMemories(), loadHistory()]);
    }
  };

  return (
    <div className={s.col} data-testid="memory-page">
      <StagedMemorySection
        onApproved={() => {
          void Promise.all([loadMemories(), loadHistory()]);
        }}
      />

      <Section
        title={`分层记忆浏览（共 ${total} 条）`}
        testId="memory-list-section"
        actions={
          <div className={s.row}>
            <Select
              size="small"
              aria-label="按记忆层筛选"
              value={layer}
              onChange={(_, d) => setLayer(d.value as '' | MemoryLayer)}
            >
              <option value="">全部层级</option>
              <option value="core">核心记忆</option>
              <option value="episodic">情景记忆</option>
              <option value="semantic">语义记忆</option>
            </Select>
            <Select
              size="small"
              aria-label="按污点标签筛选"
              value={taintFilter}
              onChange={(_, d) => setTaintFilter(d.value as 'all' | 'tainted' | 'clean')}
            >
              <option value="all">全部来源</option>
              <option value="tainted">仅受污染</option>
              <option value="clean">仅干净</option>
            </Select>
            <Input
              size="small"
              aria-label="搜索记忆关键词"
              placeholder="搜索标题、摘要或来源…"
              value={query}
              onChange={(_, d) => setQuery(d.value.slice(0, 200))}
            />
          </div>
        }
      >
        {listErr && (
          <Text className={s.err} role="alert">
            读取记忆失败：{listErr}
          </Text>
        )}
        {!items && !listErr && <Spinner label="正在读取记忆…" />}
        {items && items.length === 0 && <Text className={s.hint}>没有符合筛选条件的记忆条目。</Text>}
        {items && items.length > 0 && (
          <div className={s.col}>
            {items.map((m) => (
              <Card key={m.id} className={s.card} data-testid={`memory-item-${m.id}`}>
                <div className={s.row}>
                  <Badge appearance="tint" color={LAYER_COLORS[m.layer]}>
                    {LAYER_LABELS[m.layer]}
                  </Badge>
                  {m.tainted ? (
                    <Badge appearance="filled" color="warning" data-testid={`memory-tainted-${m.id}`}>
                      受污染
                    </Badge>
                  ) : (
                    <Badge appearance="outline" color="success">
                      干净
                    </Badge>
                  )}
                  <Text weight="semibold">
                    <UntrustedText text={m.title} />
                  </Text>
                </div>
                <Text size={200}>
                  <UntrustedText text={m.preview} />
                </Text>
                <Text size={200} className={s.hint}>
                  来源：<UntrustedText text={m.source} showWarnings={false} /> · 更新于 {formatTime(m.updated_at)}
                </Text>
              </Card>
            ))}
          </div>
        )}
      </Section>

      <Section title="核心记忆版本历史（CoreMemoryGitStore）" testId="memory-history-section">
        <Text size={200} className={s.hint}>
          当前 HEAD：{currentCommit ? <span className={s.mono}>{currentCommit}</span> : '尚无提交'}
        </Text>
        {rollbackOk && (
          <MessageBar intent="success" data-testid="memory-rollback-success">
            <MessageBarBody>{rollbackOk}</MessageBarBody>
          </MessageBar>
        )}
        {act.error && (
          <Text className={s.err} role="alert">
            回滚失败：{act.error}
          </Text>
        )}
        {confirmCommit && (
          <div className={s.confirmBox} data-testid="memory-rollback-confirm">
            <MessageBar intent="warning">
              <MessageBarBody>
                <MessageBarTitle>二次确认：回滚核心记忆</MessageBarTitle>
                即将把核心记忆恢复到提交 <span className={s.mono}>{confirmCommit.commit.slice(0, 7)}</span>（
                <UntrustedText text={confirmCommit.message} showWarnings={false} />
                ）。此操作会生成新的回滚提交，不会丢弃历史记录。
              </MessageBarBody>
            </MessageBar>
            <Field label="回滚说明（可选，记入提交日志）">
              <Input
                value={rollbackReason}
                onChange={(_, d) => setRollbackReason(d.value.slice(0, 200))}
                placeholder="例如：撤销误写入的偏好"
                aria-label="回滚说明"
              />
            </Field>
            <div className={s.row}>
              <Button appearance="primary" disabled={act.busy} onClick={() => void handleConfirmRollback()}>
                确认回滚
              </Button>
              <Button
                disabled={act.busy}
                onClick={() => {
                  setConfirmCommit(null);
                  setRollbackReason('');
                }}
              >
                取消
              </Button>
            </div>
          </div>
        )}
        {histErr && (
          <Text className={s.err} role="alert">
            读取提交历史失败：{histErr}
          </Text>
        )}
        {!history && !histErr && <Spinner size="tiny" label="正在读取版本历史…" />}
        {history && history.length === 0 && <Text className={s.hint}>暂无历史提交。</Text>}
        {history && history.length > 0 && (
          <div className={s.col}>
            {history.map((h) => {
              const isHead = currentCommit === h.commit;
              const filesChangedCount = Array.isArray(h.files_changed)
                ? h.files_changed.length
                : typeof h.files_changed === 'number' && Number.isFinite(h.files_changed)
                  ? h.files_changed
                  : 0;
              return (
                <Card key={h.commit} className={s.card} data-testid={`memory-commit-${h.commit.slice(0, 7)}`}>
                  <div className={s.row}>
                    <Text className={s.mono} weight="semibold">
                      {h.commit.slice(0, 7)}
                    </Text>
                    {isHead && (
                      <Badge appearance="filled" color="brand">
                        当前版本
                      </Badge>
                    )}
                    <Text size={200} className={s.hint} data-testid={`memory-commit-files-${h.commit.slice(0, 7)}`}>
                      {formatTime(h.timestamp)} · 变更 {filesChangedCount} 个文件
                    </Text>
                    {!isHead && (
                      <Button
                        size="small"
                        disabled={act.busy}
                        onClick={() => {
                          setRollbackOk(null);
                          setConfirmCommit(h);
                        }}
                      >
                        回滚到此版本
                      </Button>
                    )}
                  </div>
                  <Text size={200}>
                    <UntrustedText text={h.message} />
                  </Text>
                </Card>
              );
            })}
          </div>
        )}
      </Section>
    </div>
  );
}
