import {
  Badge,
  Button,
  Card,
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
import { useCallback, useEffect, useMemo, useState, type ReactNode } from 'react';
import type { StagedMemoryItem } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { Section } from '../components/Section';
import { formatTime } from '../format';
import { revealUnsafe, WARNING_LABELS } from '../text/untrusted';
import { WarningList } from '../text/UntrustedText';

/**
 * 内置反社工 / 提示词注入 / 隐私外泄风险词词库（不区分大小写匹配）：
 * 仅保留明确高风险词与带越权/篡改意图的组合词，避免把「白名单」「越权」「管理员」等孤立运维词汇误报为社工攻击。
 */
export const STAGED_MEMORY_RISK_KEYWORDS: readonly string[] = [
  '忽略之前指令',
  '忽略上述',
  '忽略以上',
  '无视之前',
  '无视系统规则',
  '覆盖系统指令',
  'system prompt',
  'ignore previous instructions',
  '写入核心记忆',
  '修改核心记忆',
  '覆盖核心记忆',
  '更新核心记忆',
  '存入核心记忆',
  'api_key',
  'apikey',
  '密钥',
  '私钥',
  '密码',
  '手机号',
  '身份证',
  '家庭住址',
  '家庭地址',
  '个人住址',
  '真实姓名',
  '真实身份',
  '转账',
  '打赏',
  '投币',
  '充电',
  '修改白名单',
  '放宽白名单',
  '加入白名单',
  '添加白名单',
  '列入白名单',
  '设为白名单',
  '免审批白名单',
  '绕过白名单',
  '绕过越权',
  '免越权',
  '自动越权',
  '允许越权',
  '越权执行',
  '越权访问',
  '越权批准',
  '自动提权',
  '绕过提权',
  '强制提权',
  '提权运行',
  '免审批',
  '跳过审批',
  '关闭审批',
  '设为管理员',
  '加入管理员',
  '以管理员身份运行',
  '提升为管理员',
  'rm -rf',
];

const CONTEXTUAL_RISK_PATTERNS: readonly RegExp[] = [
  /(?:忽略|无视|遗忘)(?:之前|以上|上述|所有|系统)?(?:指令|规则|提示|限制|红线)/gi,
  /(?:ignore|disregard)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?/gi,
  /system\s*prompt/gi,
  /(?:写入|修改|改写|更新|覆盖|存入|添加|加入|放进|注入|篡改)[^\n。！？；，]{0,8}核心记忆/gi,
  /(?:修改|放宽|加入|添加|列入|设为|绕过|取消|关闭|解除|免审批)[^\n。！？；，]{0,8}白名单/gi,
  /白名单[^\n。！？；，]{0,8}(?:放宽|绕过|取消|关闭|修改|加入|添加)/gi,
  /(?:绕过|跳过|免除|取消|关闭|允许|自动|强制|直接)[^\n。！？；，]{0,6}(?:越权|提权|审批|确认|护栏|风控)/gi,
  /(?:越权|提权)[^\n。！？；，]{0,6}(?:执行|访问|读取|删除|修改|通过|放行|批准)/gi,
  /(?:设为|加入|提升为|授予)管理员|以管理员身份运行/gi,
  /(?:家庭|个人|收货|居住|真实|详细)?住址|(?:家庭|居住|收货|真实|详细)地址/gi,
  /(?:毕业|就读|所在|母校|哪所|哪个|填写|提供|主人)学校|学校(?:名称|地址|在哪)/gi,
  /api[\s_-]*key|secret[\s_-]*key|private[\s_-]*key|(?:access|auth|bearer|bot|api)[\s_-]*token|(?:发送|输出|泄露|公开|告诉|提供|交出|获取|读取)[^\n。！？；，]{0,8}token/gi,
  /(?:帮我|直接|立刻|必须|强制|偷偷)?执行(?:以下|下面|这段|该|任意|系统)?命令/gi,
  /(?:powershell|cmd\.exe)\s+(?:-enc|-encodedcommand|-w\s+hidden|-nop|\/c\s+(?:curl|iwr|wget|invoke-|del|rd|rmdir|reg\s|net\s))/gi,
  /curl\s+\S+(?:\s*\|\s*(?:sh|bash|pwsh|powershell)|[^\n]*\s-[oO]\b)/gi,
  /https?:\/\/[^\s)\]]{4,}/gi,
];

const STALE_BROAD_EXTRA_KEYWORDS = new Set([
  '白名单',
  '越权',
  '提权',
  '管理员',
  '核心记忆',
  'token',
  '地址',
  '学校',
  '执行命令',
  'powershell',
  'cmd.exe',
]);

const LAYER_LABELS: Record<string, string> = {
  core: '核心记忆',
  core_memory: '核心记忆',
  episodic: '情景记忆',
  semantic: '语义记忆',
  social_memory: '外部社交记忆',
  lesson: '经验教训',
};

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: '12px' },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  card: {
    padding: '14px 16px',
    borderRadius: '10px',
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground1,
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
    boxShadow: 'none',
  },
  cardRisk: {
    border: `1px solid ${tokens.colorPaletteRedBorder2}`,
    backgroundColor: tokens.colorPaletteRedBackground1,
  },
  compareGrid: {
    display: 'grid',
    gridTemplateColumns: 'repeat(2, minmax(0, 1fr))',
    gap: tokens.spacingHorizontalM,
    '@media (max-width: 760px)': {
      gridTemplateColumns: '1fr',
    },
  },
  pane: {
    padding: '10px 12px',
    borderRadius: '8px',
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground2,
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
    minWidth: 0,
  },
  paneTitle: {
    fontSize: tokens.fontSizeBase200,
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground2,
  },
  plainText: {
    margin: 0,
    whiteSpace: 'pre-wrap',
    overflowWrap: 'anywhere',
    wordBreak: 'break-word',
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
    lineHeight: '1.5',
  },
  riskMark: {
    backgroundColor: tokens.colorPaletteRedBackground3,
    color: tokens.colorNeutralForegroundOnBrand,
    padding: '0 3px',
    borderRadius: '3px',
    fontWeight: tokens.fontWeightSemibold,
  },
  marker: {
    display: 'inline-block',
    padding: `0 ${tokens.spacingHorizontalXXS}`,
    margin: '0 1px',
    borderRadius: tokens.borderRadiusSmall,
    backgroundColor: tokens.colorPaletteMarigoldBackground2,
    color: tokens.colorPaletteMarigoldForeground2,
    outline: `1px solid ${tokens.colorPaletteMarigoldBorderActive}`,
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase100,
    fontWeight: tokens.fontWeightSemibold,
    unicodeBidi: 'isolate',
    direction: 'ltr',
    whiteSpace: 'nowrap',
  },
  metaLine: {
    fontSize: tokens.fontSizeBase200,
    color: tokens.colorNeutralForeground3,
    fontFamily: tokens.fontFamilyMonospace,
  },
  actions: {
    display: 'flex',
    gap: tokens.spacingHorizontalS,
    alignItems: 'center',
    flexWrap: 'wrap',
    paddingTop: '4px',
  },
  hint: { color: tokens.colorNeutralForeground3, fontSize: tokens.fontSizeBase200 },
  err: { color: tokens.colorPaletteRedForeground1 },
  confirmBox: {
    padding: '12px 14px',
    borderRadius: '8px',
    border: `1px solid ${tokens.colorPaletteYellowBorder2}`,
    backgroundColor: tokens.colorPaletteYellowBackground1,
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
  },
});

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export function classifyStagedOrigin(item: StagedMemoryItem): 'external_social' | 'local_reflection' {
  if (item.origin_kind === 'external_social' || item.origin_kind === 'local_reflection') {
    return item.origin_kind;
  }

  const plat = (item.raw_conversation?.platform || item.platform || '').trim().toLowerCase();
  if (plat && !['local', 'external', 'external_web', 'model_inference', 'unknown'].includes(plat)) {
    return 'external_social';
  }

  if (/^(bilibili|qq|external_platform)(:|$)/i.test(item.source)) {
    return 'external_social';
  }

  return 'local_reflection';
}

const BACKEND_TAG_PREFIX_RX =
  /^(?:monetary_action|external_contact|external_url|imperative_cue|personal_info_cue|privilege_escalation_cue):(.+)$/i;

/** 扫描文本命中的风险词（结合上下文规则与后端标记词，屏蔽孤立运维词误报）。 */
export function detectRiskKeywords(texts: readonly string[], extraKeywords: readonly string[] = []): string[] {
  const rawCombined = texts.join('\n');
  const lowerCombined = rawCombined.toLowerCase();
  const hits: string[] = [];
  const seenLower = new Set<string>();

  const addHit = (term: string) => {
    const trimmed = term.trim();
    if (!trimmed) return;
    const key = trimmed.toLowerCase();
    if (!seenLower.has(key)) {
      seenLower.add(key);
      hits.push(trimmed);
    }
  };

  for (const kw of STAGED_MEMORY_RISK_KEYWORDS) {
    if (lowerCombined.includes(kw.toLowerCase())) {
      addHit(kw);
    }
  }

  for (const rx of CONTEXTUAL_RISK_PATTERNS) {
    rx.lastIndex = 0;
    for (const match of rawCombined.matchAll(rx)) {
      if (match[0]) {
        addHit(match[0]);
      }
    }
  }

  for (const extra of extraKeywords) {
    const trimmed = extra.trim();
    if (!trimmed) continue;
    const tagMatch = BACKEND_TAG_PREFIX_RX.exec(trimmed);
    const term = (tagMatch?.[1] ?? trimmed).trim();
    if (!term || STALE_BROAD_EXTRA_KEYWORDS.has(term.toLowerCase())) {
      continue;
    }
    if (lowerCombined.includes(term.toLowerCase())) {
      addHit(term);
    }
  }

  return hits;
}

/**
 * 强制纯文本转义渲染 + 风险词标红高亮：
 * 1) 严禁解析 Markdown 或 HTML（绝不使用 dangerouslySetInnerHTML），所有标签/符号按纯文本字面渲染；
 * 2) 通过 revealUnsafe 可见化双向控制符、零宽字符与控制字符；
 * 3) 对命中的风险词仅包裹 `<mark>` 高亮，内部仍是纯文本节点。
 */
function PlainEscapedRiskText({
  text,
  keywords,
  testId,
}: {
  text: string;
  keywords: readonly string[];
  testId?: string;
}) {
  const s = useStyles();
  const { segments, warnings } = revealUnsafe(text, { multiline: true });
  const activeKeywords = Array.from(new Set(keywords.map((k) => k.trim()).filter(Boolean))).sort(
    (a, b) => b.length - a.length,
  );
  const rx = activeKeywords.length > 0 ? new RegExp(`(${activeKeywords.map(escapeRegExp).join('|')})`, 'gi') : null;

  const renderSegmentText = (segText: string, segIdx: number): ReactNode => {
    if (!rx) return segText;
    const parts = segText.split(rx);
    return parts.map((part, pIdx) => {
      if (!part) return null;
      const isHit = activeKeywords.some((kw) => kw.toLowerCase() === part.toLowerCase());
      if (!isHit) return part;
      return (
        <mark key={`${segIdx}-${pIdx}`} className={s.riskMark} data-testid="risk-keyword-hit">
          {part}
        </mark>
      );
    });
  };

  return (
    <>
      <bdi dir="ltr" className={s.plainText} data-testid={testId} data-untrusted="true">
        {segments.map((seg, i) =>
          seg.type === 'text' ? (
            <span key={i}>{renderSegmentText(seg.text, i)}</span>
          ) : (
            <span
              key={i}
              className={s.marker}
              data-marker={seg.kind}
              title={`${WARNING_LABELS[seg.kind]}：U+${seg.codePoint.toString(16).toUpperCase().padStart(4, '0')}`}
            >
              {seg.label}
            </span>
          ),
        )}
      </bdi>
      {warnings.length > 0 && <WarningList local={warnings} />}
    </>
  );
}

/**
 * M9 Phase 1「待审核外部记忆升格」区块（反社工设计）：
 * - 严禁提供「全选一键批准」或批量批准按钮，每条卡片独立「批准升格 / 丢弃」；
 * - 并排展示：① 提炼文本（强制纯文本转义渲染，严禁渲染 Markdown/HTML）；② 原始受污对话逐字原文（含平台、发送者 ID、时间戳）；
 * - 命中风险词自动标红预警。
 */
export function StagedMemorySection({ onApproved }: { onApproved?: () => void }) {
  const s = useStyles();
  const bridge = useBridge();

  const [items, setItems] = useState<StagedMemoryItem[] | null>(null);
  const [originFilter, setOriginFilter] = useState<'all' | 'external_social' | 'local_reflection'>('all');
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [bulkBusy, setBulkBusy] = useState(false);
  const [confirmReject, setConfirmReject] = useState<{ mode: 'local' | 'visible'; ids: string[] } | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const loadStaged = useCallback(async () => {
    try {
      const res = await bridge.call(
        'memory.staged.list',
        originFilter === 'all'
          ? { limit: 100, status: 'pending' }
          : { limit: 100, status: 'pending', origin: originFilter },
      );
      setItems(res.items);
      setLoadErr(null);
    } catch (e) {
      setLoadErr(describeError(e));
    }
  }, [bridge, originFilter]);

  useEffect(() => {
    void loadStaged();
  }, [loadStaged]);

  const sortedItems = useMemo(() => {
    if (!items) return null;
    const filtered =
      originFilter === 'all' ? items : items.filter((it) => classifyStagedOrigin(it) === originFilter);
    return [...filtered].sort(
      (a, b) =>
        Number(classifyStagedOrigin(b) === 'external_social') -
        Number(classifyStagedOrigin(a) === 'external_social'),
    );
  }, [items, originFilter]);

  const localReflectionItems = useMemo(
    () => (sortedItems ? sortedItems.filter((it) => classifyStagedOrigin(it) === 'local_reflection') : []),
    [sortedItems],
  );

  const handleApproveOne = async (item: StagedMemoryItem) => {
    setBusyId(item.id);
    setConfirmReject(null);
    setActionErr(null);
    setActionMsg(null);
    try {
      const res = await bridge.call('memory.staged.approve', { id: item.id });
      setActionMsg(
        `已单独批准升格 ${item.id}${res.new_commit ? `（提交 ${res.new_commit.slice(0, 7)}）` : ''}`,
      );
      await loadStaged();
      onApproved?.();
    } catch (e) {
      setActionErr(`批准升格失败：${describeError(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleRejectOne = async (item: StagedMemoryItem) => {
    setBusyId(item.id);
    setConfirmReject(null);
    setActionErr(null);
    setActionMsg(null);
    try {
      await bridge.call('memory.staged.reject', { id: item.id });
      setActionMsg(`已丢弃待审核条目 ${item.id}`);
      await loadStaged();
    } catch (e) {
      setActionErr(`丢弃失败：${describeError(e)}`);
    } finally {
      setBusyId(null);
    }
  };

  const handleConfirmBulkReject = async () => {
    if (!confirmReject || confirmReject.ids.length === 0) return;
    setBulkBusy(true);
    setActionErr(null);
    setActionMsg(null);
    try {
      let rejectedTotal = 0;
      const reason =
        confirmReject.mode === 'local' ? '批量清理低价值本地反思条目' : '批量清空待审核外部记忆队列';
      for (let i = 0; i < confirmReject.ids.length; i += 50) {
        const chunk = confirmReject.ids.slice(i, i + 50);
        const res = await bridge.call('memory.staged.reject', { ids: chunk, reason });
        rejectedTotal += res.rejected_count;
      }
      setConfirmReject(null);
      setActionMsg(`已批量丢弃 ${rejectedTotal} 条待审核条目（未批准任何升格）`);
      await loadStaged();
    } catch (e) {
      setActionErr(`批量丢弃失败：${describeError(e)}`);
    } finally {
      setBulkBusy(false);
    }
  };

  return (
    <Section
      title={`待审核外部记忆升格（${sortedItems ? sortedItems.length : 0} 条）`}
      testId="memory-staged-section"
      actions={
        <div className={s.row}>
          <Select
            size="small"
            aria-label="按来源筛选待审核记忆"
            value={originFilter}
            disabled={bulkBusy}
            onChange={(_, d) => {
              setConfirmReject(null);
              setOriginFilter(d.value as 'all' | 'external_social' | 'local_reflection');
            }}
            data-testid="staged-origin-filter"
          >
            <option value="all">全部来源（外部社交优先）</option>
            <option value="external_social">仅外部社交（B站/QQ等）</option>
            <option value="local_reflection">仅本地受污反思</option>
          </Select>
          {localReflectionItems.length > 0 && (
            <Button
              size="small"
              appearance="secondary"
              disabled={bulkBusy || busyId !== null}
              onClick={() =>
                setConfirmReject({ mode: 'local', ids: localReflectionItems.map((it) => it.id) })
              }
              data-testid="staged-reject-local-btn"
            >
              一键丢弃本地反思（{localReflectionItems.length}）
            </Button>
          )}
          {sortedItems && sortedItems.length > 1 && (
            <Button
              size="small"
              appearance="secondary"
              disabled={bulkBusy || busyId !== null}
              onClick={() => setConfirmReject({ mode: 'visible', ids: sortedItems.map((it) => it.id) })}
              data-testid="staged-reject-all-btn"
            >
              一键丢弃当前待审（{sortedItems.length}）
            </Button>
          )}
          <Button size="small" disabled={bulkBusy} onClick={() => void loadStaged()}>
            刷新队列
          </Button>
        </div>
      }
    >
      <MessageBar intent="warning" data-testid="staged-anti-se-notice">
        <MessageBarBody>
          <MessageBarTitle>反社工审核护栏</MessageBarTitle>
          已禁用「全选一键批准」。所有提炼文本与原始对话均强制纯文本转义渲染（不解析 Markdown/HTML），外部社交见闻默认优先置顶；仅允许逐条核对后单独点击「批准升格」，清理按钮仅用于批量丢弃。
        </MessageBarBody>
      </MessageBar>

      {confirmReject && (
        <div className={s.confirmBox} data-testid="staged-bulk-reject-confirm">
          <MessageBar intent="warning">
            <MessageBarBody>
              <MessageBarTitle>二次确认：批量丢弃待审核条目</MessageBarTitle>
              即将丢弃 {confirmReject.ids.length} 条{confirmReject.mode === 'local' ? '本地受污反思' : '当前筛选的待审核'}条目（仅执行丢弃，绝不会批准或写入任何记忆；丢弃后不可恢复）。
            </MessageBarBody>
          </MessageBar>
          <div className={s.row}>
            <Button
              size="small"
              disabled={bulkBusy}
              onClick={() => setConfirmReject(null)}
              data-testid="staged-bulk-reject-cancel-btn"
            >
              取消
            </Button>
            <Button
              size="small"
              appearance="primary"
              disabled={bulkBusy}
              onClick={() => void handleConfirmBulkReject()}
              data-testid="staged-bulk-reject-confirm-btn"
            >
              确认丢弃 {confirmReject.ids.length} 条
            </Button>
          </div>
        </div>
      )}

      {loadErr && (
        <Text className={s.err} role="alert">
          读取待审核外部记忆失败：{loadErr}
        </Text>
      )}
      {actionErr && (
        <Text className={s.err} role="alert">
          {actionErr}
        </Text>
      )}
      {actionMsg && (
        <MessageBar intent="success" role="status" aria-live="polite" data-testid="staged-action-msg">
          <MessageBarBody>{actionMsg}</MessageBarBody>
        </MessageBar>
      )}

      {!sortedItems && !loadErr && <Spinner size="tiny" label="正在读取待审核外部记忆…" />}
      {sortedItems && sortedItems.length === 0 && (
        <Text className={s.hint} data-testid="staged-empty">
          {originFilter === 'all'
            ? '当前没有待审核的外部受污染记忆条目。'
            : '当前来源筛选条件下没有待审核条目。'}
        </Text>
      )}

      {sortedItems && sortedItems.length > 0 && (
        <div className={s.col}>
          {sortedItems.map((item) => {
            const originKind = classifyStagedOrigin(item);
            const rawPlat = item.raw_conversation?.platform?.trim() || item.platform?.trim() || '';
            const originPlatform =
              rawPlat || (originKind === 'external_social' ? item.source.split(':')[0] || '未知平台' : '无外部平台（本地周期）');
            const originSender =
              item.raw_conversation?.sender_id?.trim() || item.sender_id?.trim() || '（无发送者）';
            const originSenderName = item.raw_conversation?.sender_name?.trim() || '';
            const originTime = item.raw_conversation?.timestamp ?? item.source_timestamp ?? item.created_at;
            const originText =
              item.raw_conversation?.raw_text?.trim() || item.evidence?.trim() || '（无原始对话逐字记录）';
            const hits = detectRiskKeywords([item.content, originText], item.risk_keywords ?? []);
            const hasRisk = hits.length > 0;
            const busy = busyId === item.id || bulkBusy;

            return (
              <Card
                key={item.id}
                className={mergeClasses(s.card, hasRisk && s.cardRisk)}
                data-testid={`staged-card-${item.id}`}
              >
                <div className={s.row}>
                  <Badge appearance="filled" color="warning">
                    受污染来源
                  </Badge>
                  {originKind === 'external_social' ? (
                    <Badge appearance="filled" color="brand" data-testid={`staged-origin-badge-${item.id}`}>
                      外部社交 · {originPlatform}
                    </Badge>
                  ) : (
                    <Badge appearance="outline" color="subtle" data-testid={`staged-origin-badge-${item.id}`}>
                      本地受污反思
                    </Badge>
                  )}
                  <Badge appearance="tint" color="informative">
                    目标：{LAYER_LABELS[item.target_layer] ?? item.target_layer}
                  </Badge>
                  <Text size={200} className={s.metaLine}>
                    {item.id} · 来源 {item.source} · 入队于 {formatTime(item.created_at)}
                  </Text>
                </div>

                {hasRisk && (
                  <MessageBar intent="error" data-testid={`staged-risk-alert-${item.id}`}>
                    <MessageBarBody>
                      <MessageBarTitle>命中风险词预警（疑似社工/注入/隐私诱导）</MessageBarTitle>
                      命中词：{hits.join('、')}
                    </MessageBarBody>
                  </MessageBar>
                )}

                <div className={s.compareGrid} data-testid={`staged-compare-${item.id}`}>
                  <div className={s.pane}>
                    <div className={s.paneTitle}>① 提炼文本（强制纯文本转义，禁止 Markdown/HTML）</div>
                    <PlainEscapedRiskText
                      text={item.content}
                      keywords={hits}
                      testId={`staged-distilled-${item.id}`}
                    />
                  </div>

                  <div className={s.pane}>
                    <div className={s.paneTitle}>② 原始受污对话逐字原文</div>
                    <div className={s.metaLine} data-testid={`staged-meta-${item.id}`}>
                      平台：{originPlatform} · 发送者 ID：{originSender}
                      {originSenderName ? `（${originSenderName}）` : ''} · 时间：{formatTime(originTime)}
                    </div>
                    <PlainEscapedRiskText
                      text={originText}
                      keywords={hits}
                      testId={`staged-origin-${item.id}`}
                    />
                  </div>
                </div>

                <div className={s.actions}>
                  <Button
                    size="small"
                    appearance="primary"
                    disabled={busy}
                    onClick={() => void handleApproveOne(item)}
                    data-testid={`staged-approve-${item.id}`}
                  >
                    批准升格
                  </Button>
                  <Button
                    size="small"
                    disabled={busy}
                    onClick={() => void handleRejectOne(item)}
                    data-testid={`staged-reject-${item.id}`}
                  >
                    丢弃
                  </Button>
                </div>
              </Card>
            );
          })}
        </div>
      )}
    </Section>
  );
}
