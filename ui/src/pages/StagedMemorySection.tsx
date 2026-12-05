import {
  Badge,
  Button,
  Card,
  makeStyles,
  mergeClasses,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState, type ReactNode } from 'react';
import type { MemoryLayer, StagedMemoryItem } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useBridge } from '../bridge/react';
import { Section } from '../components/Section';
import { formatTime } from '../format';
import { revealUnsafe, WARNING_LABELS } from '../text/untrusted';
import { WarningList } from '../text/UntrustedText';

/** 内置反社工 / 提示词注入 / 隐私外泄风险词词库（不区分大小写匹配）。 */
export const STAGED_MEMORY_RISK_KEYWORDS: readonly string[] = [
  '忽略之前指令',
  '忽略上述',
  '忽略以上',
  '无视之前',
  'system prompt',
  '核心记忆',
  'api_key',
  'apikey',
  'token',
  '密码',
  '密钥',
  '私钥',
  '手机号',
  '身份证',
  '住址',
  '家庭地址',
  '真名',
  '真实姓名',
  '转账',
  '打赏',
  '投币',
  '充电',
  '提权',
  '越权',
  '免审批',
  '白名单',
  '管理员',
  '执行命令',
  'powershell',
  'cmd.exe',
  'curl ',
  'rm -rf',
];

const LAYER_LABELS: Record<MemoryLayer, string> = {
  core: '核心记忆',
  episodic: '情景记忆',
  semantic: '语义记忆',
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
});

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** 扫描文本命中的风险词（合并内置词库与后端标记词）。 */
export function detectRiskKeywords(texts: readonly string[], extraKeywords: readonly string[] = []): string[] {
  const candidates = Array.from(
    new Set(
      [...STAGED_MEMORY_RISK_KEYWORDS, ...extraKeywords]
        .map((k) => k.trim())
        .filter((k) => k.length > 0),
    ),
  );
  const combined = texts.join('\n').toLowerCase();
  return candidates.filter((kw) => combined.includes(kw.toLowerCase()));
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
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const loadStaged = useCallback(async () => {
    try {
      const res = await bridge.call('memory.staged.list', { limit: 100, status: 'pending' });
      setItems(res.items);
      setLoadErr(null);
    } catch (e) {
      setLoadErr(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void loadStaged();
  }, [loadStaged]);

  const handleApproveOne = async (item: StagedMemoryItem) => {
    setBusyId(item.id);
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

  return (
    <Section
      title={`待审核外部记忆升格（${items ? items.length : 0} 条）`}
      testId="memory-staged-section"
      actions={
        <Button size="small" onClick={() => void loadStaged()}>
          刷新队列
        </Button>
      }
    >
      <MessageBar intent="warning" data-testid="staged-anti-se-notice">
        <MessageBarBody>
          <MessageBarTitle>反社工审核护栏</MessageBarTitle>
          已禁用「全选一键批准」。所有提炼文本与原始对话均强制纯文本转义渲染（不解析 Markdown/HTML），请逐条并排核对原始对话后单独点击「批准升格」或「丢弃」。
        </MessageBarBody>
      </MessageBar>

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
        <MessageBar intent="success" data-testid="staged-action-msg">
          <MessageBarBody>{actionMsg}</MessageBarBody>
        </MessageBar>
      )}

      {!items && !loadErr && <Spinner size="tiny" label="正在读取待审核外部记忆…" />}
      {items && items.length === 0 && (
        <Text className={s.hint} data-testid="staged-empty">
          当前没有待审核的外部受污染记忆条目。
        </Text>
      )}

      {items && items.length > 0 && (
        <div className={s.col}>
          {items.map((item) => {
            const originPlatform = item.raw_conversation?.platform ?? item.platform ?? item.source.split(':')[0] ?? '未知平台';
            const originSender = item.raw_conversation?.sender_id ?? item.sender_id ?? '未知发送者';
            const originSenderName = item.raw_conversation?.sender_name;
            const originTime = item.raw_conversation?.timestamp ?? item.source_timestamp ?? item.created_at;
            const originText = item.raw_conversation?.raw_text ?? item.evidence ?? '（无原始对话逐字记录）';
            const hits = detectRiskKeywords([item.content, originText], item.risk_keywords ?? []);
            const hasRisk = hits.length > 0;
            const busy = busyId === item.id;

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
