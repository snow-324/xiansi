import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  makeStyles,
  mergeClasses,
  MessageBar,
  MessageBarActions,
  MessageBarBody,
  MessageBarTitle,
  Select,
  Spinner,
  Text,
  tokens,
} from '@fluentui/react-components';
import {
  ChevronDown12Regular,
  ChevronRight12Regular,
  Clock16Regular,
  Desktop16Regular,
  Money16Regular,
  Shield16Regular,
} from '@fluentui/react-icons';
import type { ActivityMode, Cycle, IntegrityVerifyResult, ModelsBalanceResult, Overview, SpendThresholdName, VirtualDesktopFrame, VirtualDesktopStatus } from '../bridge/contract';
import { describeError } from '../bridge/client';
import { useAction, useBridge, useBridgeEvent } from '../bridge/react';
import type { PendingCommandState } from '../components/CommandBox';
import { LifeOrb } from '../components/LifeOrb';
import { KeyValues } from '../components/Section';
import { PermissionModePanel } from '../components/PermissionModePanel';
import {
  applyCycleStreamEvent,
  buildActivityTimeline,
  buildCycleProcessItems,
  buildTimelineEntries,
  describeCycleProgress,
  extractLiveStreamingReply,
  findMatchingTurnForPending,
  formatProcessSummaryLine,
  type LiveCycleStreamState,
  type ProcessItem,
  type ProcessToolItem,
} from '../conversation';
import {
  ACTIVITY_HINTS,
  ACTIVITY_LABELS,
  BREAKER_LABELS,
  formatTime,
  LIFE_LABELS,
  lockReasonLabel,
  THRESHOLD_LABELS,
  toolLabel,
  WAKE_SOURCE_LABELS,
  yuan,
} from '../format';
import { SafeMarkdown } from '../text/SafeMarkdown';
import { UntrustedText } from '../text/UntrustedText';
import { isPredominantlyChinese, useReasoningAutoTranslate } from '../preferences';
import { formatLastActionText, isUiaUnsupportedSurface, resolveFrameImageSrc } from './VirtualDesktopPanel';
import type { PageName } from '../App';

const QUICK_PROMPTS = [
  '查看 D 盘可用空间',
  '总结最近的工作进展',
  '检查待确认事项',
] as const;

const ALERT_LABELS: Record<string, string> = {
  card_reminder: '卡片 14 天没处理',
  stale_card: '卡片 14 天没处理',
  free_zone_size_warning: '自由区容量提醒',
  snapshot_purge_failed: '快照清理失败',
  breaker_tripped: '触发熔断',
  integrity: '完整性异常',
  llm_error: '模型调用异常',
  breaker: '触发熔断',
};

const useStyles = makeStyles({
  pageWrap: {
    display: 'flex',
    flexDirection: 'column',
    gap: '20px',
    minHeight: 'calc(100vh - 196px)',
  },
  // 极简单行生命态眉栏：把主视野全部让给「动态」
  presenceBar: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '16px',
    flexWrap: 'wrap',
    paddingBottom: '16px',
    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  presenceLeft: {
    display: 'flex',
    alignItems: 'center',
    gap: '14px',
    minWidth: 0,
  },
  presenceCopy: {
    display: 'flex',
    flexDirection: 'column',
    gap: '2px',
    minWidth: 0,
  },
  presenceTitleRow: {
    display: 'flex',
    alignItems: 'baseline',
    gap: '10px',
    flexWrap: 'wrap',
  },
  lifeTitle: {
    fontSize: '28px',
    lineHeight: '36px',
    fontWeight: tokens.fontWeightSemibold,
    letterSpacing: '-0.02em',
    color: tokens.colorNeutralForeground1,
    margin: 0,
  },
  metaLine: {
    fontSize: '12px',
    lineHeight: '18px',
    color: tokens.colorNeutralForeground3,
    fontVariantNumeric: 'tabular-nums',
  },
  presenceActions: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    flexWrap: 'wrap',
  },
  pendingBtn: {
    borderRadius: '7px',
    fontWeight: tokens.fontWeightMedium,
  },
  calmHint: {
    fontSize: '12px',
    color: tokens.colorNeutralForeground3,
  },
  // 核心画布：以动态为主角的时间线
  chronicleSection: {
    flexGrow: 1,
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
    minWidth: 0,
  },
  sectionHead: {
    display: 'flex',
    alignItems: 'baseline',
    justifyContent: 'space-between',
    gap: '12px',
  },
  sectionHeading: {
    fontSize: '18px',
    lineHeight: '26px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
    letterSpacing: '-0.01em',
    margin: 0,
  },
  textLinkBtn: {
    border: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorBrandForeground1,
    fontSize: '13px',
    fontFamily: 'inherit',
    padding: '2px 0',
    cursor: 'pointer',
    whiteSpace: 'nowrap',
    ':hover': {
      textDecoration: 'underline',
    },
  },
  timelineFeed: {
    display: 'flex',
    flexDirection: 'column',
  },
  timelineEntry: {
    display: 'grid',
    gridTemplateColumns: '56px minmax(0, 1fr)',
    columnGap: '20px',
    paddingTop: '18px',
    paddingBottom: '18px',
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
    '@media (max-width: 520px)': {
      gridTemplateColumns: 'minmax(0, 1fr)',
      rowGap: '6px',
    },
  },
  entryTime: {
    fontSize: '12px',
    lineHeight: '24px',
    color: tokens.colorNeutralForeground3,
    fontVariantNumeric: 'tabular-nums',
    whiteSpace: 'nowrap',
  },
  entryBody: {
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
    minWidth: 0,
  },
  userNote: {
    display: 'flex',
    flexDirection: 'column',
    gap: '3px',
    padding: '10px 14px',
    borderRadius: '8px',
    backgroundColor: tokens.colorNeutralBackground2,
  },
  userNoteLabel: {
    fontSize: '11px',
    lineHeight: '16px',
    fontWeight: tokens.fontWeightMedium,
    color: tokens.colorNeutralForeground3,
  },
  userNoteText: {
    fontSize: '13px',
    lineHeight: '1.65',
    color: tokens.colorNeutralForeground2,
  },
  replyProse: {
    fontSize: '15px',
    lineHeight: '1.8',
    color: tokens.colorNeutralForeground1,
    maxWidth: '100%',
    letterSpacing: '0.005em',
  },
  paragraphs: {
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
  },
  paragraph: {
    margin: 0,
    overflowWrap: 'anywhere',
  },
  wakeCue: {
    display: 'flex',
    alignItems: 'baseline',
    gap: '6px',
    flexWrap: 'wrap',
    fontSize: '13px',
    lineHeight: '20px',
    color: tokens.colorNeutralForeground3,
  },
  wakeSourceTag: {
    fontWeight: tokens.fontWeightMedium,
    color: tokens.colorNeutralForeground2,
    whiteSpace: 'nowrap',
  },
  thinkingToggle: {
    alignSelf: 'flex-start',
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    border: 'none',
    backgroundColor: 'transparent',
    padding: '2px 0',
    fontSize: '12px',
    lineHeight: '18px',
    fontFamily: 'inherit',
    color: tokens.colorNeutralForeground3,
    fontVariantNumeric: 'tabular-nums',
    cursor: 'pointer',
    transitionProperty: 'color',
    transitionDuration: '140ms',
    ':hover': {
      color: tokens.colorBrandForeground1,
    },
  },
  thinkingToggleOpen: {
    color: tokens.colorBrandForeground1,
  },
  thinkingPanel: {
    marginTop: '2px',
    paddingLeft: '14px',
    borderLeft: `2px solid ${tokens.colorNeutralStroke2}`,
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
  },
  p2BlockWrap: {
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
  },
  p2SummaryLine: {
    fontSize: '12px',
    lineHeight: '18px',
    color: tokens.colorNeutralForeground3,
    fontVariantNumeric: 'tabular-nums',
  },
  p2ReasoningBox: {
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
  },
  p2ReasoningHeader: {
    display: 'flex',
    alignItems: 'center',
    gap: '8px',
    flexWrap: 'wrap',
  },
  p2ReasoningToggle: {
    alignSelf: 'flex-start',
    display: 'inline-flex',
    alignItems: 'center',
    gap: '5px',
    border: 'none',
    backgroundColor: 'transparent',
    padding: '2px 0',
    fontSize: '12px',
    lineHeight: '18px',
    fontFamily: 'inherit',
    fontWeight: tokens.fontWeightMedium,
    color: tokens.colorNeutralForeground3,
    cursor: 'pointer',
    ':hover': {
      color: tokens.colorNeutralForeground1,
    },
  },
  p2ReasoningAction: {
    border: 'none',
    backgroundColor: 'transparent',
    padding: '1px 4px',
    borderRadius: tokens.borderRadiusSmall,
    fontSize: '11px',
    lineHeight: '16px',
    fontFamily: 'inherit',
    color: tokens.colorBrandForeground1,
    cursor: 'pointer',
    ':hover': {
      backgroundColor: tokens.colorNeutralBackground2Hover,
    },
  },
  p2ReasoningMeta: {
    fontSize: '11px',
    lineHeight: '16px',
    color: tokens.colorNeutralForeground4,
  },
  p2ReasoningText: {
    borderRadius: '8px',
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke3}`,
    padding: '8px 10px',
    fontSize: '12px',
    lineHeight: '1.65',
    color: tokens.colorNeutralForeground3,
    whiteSpace: 'pre-wrap',
    overflowWrap: 'anywhere',
  },
  p2ThoughtProse: {
    fontSize: '13px',
    lineHeight: '1.65',
    color: tokens.colorNeutralForeground2,
    overflowWrap: 'anywhere',
  },
  p2ToolGroupWrap: {
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
  },
  p2ToolGroupToggle: {
    alignSelf: 'flex-start',
    display: 'inline-flex',
    alignItems: 'center',
    gap: '5px',
    border: 'none',
    backgroundColor: 'transparent',
    padding: '2px 0',
    fontSize: '12px',
    lineHeight: '18px',
    fontFamily: 'inherit',
    color: tokens.colorNeutralForeground2,
    cursor: 'pointer',
    textAlign: 'left',
    ':hover': {
      color: tokens.colorBrandForeground1,
    },
  },
  p2ToolList: {
    margin: '2px 0 0 0',
    padding: '0 0 0 14px',
    listStyleType: 'none',
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
    borderLeft: `1px solid ${tokens.colorNeutralStroke3}`,
  },
  p2ToolRow: {
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
  },
  p2ToolRowBtn: {
    alignSelf: 'flex-start',
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    border: 'none',
    backgroundColor: 'transparent',
    padding: '1px 0',
    fontSize: '12px',
    lineHeight: '18px',
    fontFamily: 'inherit',
    color: tokens.colorNeutralForeground2,
    cursor: 'pointer',
    textAlign: 'left',
    ':hover': {
      color: tokens.colorNeutralForeground1,
    },
  },
  thinkingToolBox: {
    marginTop: '2px',
    padding: '6px 10px',
    borderRadius: '6px',
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke3}`,
    fontSize: '12px',
    lineHeight: '1.55',
    color: tokens.colorNeutralForeground2,
    overflowWrap: 'anywhere',
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
  },
  thinkingToolOk: {
    color: tokens.colorBrandForeground1,
    fontWeight: tokens.fontWeightMedium,
  },
  thinkingToolErr: {
    color: tokens.colorPaletteRedForeground1,
    fontWeight: tokens.fontWeightMedium,
  },
  thinkingFootnote: {
    fontSize: '11px',
    lineHeight: '18px',
    color: tokens.colorNeutralForeground3,
    fontVariantNumeric: 'tabular-nums',
  },
  // 直接融入动态时间线的「睡觉留闹钟」条目
  alarmEntry: {
    display: 'grid',
    gridTemplateColumns: '56px minmax(0, 1fr)',
    columnGap: '20px',
    paddingTop: '18px',
    paddingBottom: '18px',
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
    '@media (max-width: 520px)': {
      gridTemplateColumns: 'minmax(0, 1fr)',
      rowGap: '6px',
    },
  },
  alarmEntryLast: {
    borderBottom: 'none',
  },
  alarmLead: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '7px',
    flexWrap: 'wrap',
    fontSize: '15px',
    lineHeight: '24px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorBrandForeground1,
  },
  alarmClock: {
    fontSize: '12px',
    lineHeight: '18px',
    fontWeight: tokens.fontWeightRegular,
    color: tokens.colorNeutralForeground3,
    fontVariantNumeric: 'tabular-nums',
  },
  alarmReason: {
    fontSize: '14px',
    lineHeight: '1.7',
    color: tokens.colorNeutralForeground2,
  },
  thinkingRow: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '8px',
    fontSize: '14px',
    color: tokens.colorBrandForeground1,
  },
  emptyChronicle: {
    padding: '20px 0 8px 0',
    fontSize: '14px',
    color: tokens.colorNeutralForeground3,
  },
  quickBar: {
    display: 'flex',
    alignItems: 'baseline',
    gap: '16px',
    flexWrap: 'wrap',
    paddingTop: '4px',
  },
  quickLabel: {
    fontSize: '12px',
    color: tokens.colorNeutralForeground3,
  },
  quickLink: {
    border: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground2,
    fontSize: '13px',
    fontFamily: 'inherit',
    padding: '2px 0',
    borderBottom: `1px dashed ${tokens.colorNeutralStroke1}`,
    cursor: 'pointer',
    transitionProperty: 'color, border-color',
    transitionDuration: '140ms',
    ':hover': {
      color: tokens.colorBrandForeground1,
      borderBottomColor: tokens.colorBrandStroke1,
    },
  },
  // Codex 风格的底部紧凑集成按钮条（活动模式 / 花费 / 权限 / 虚拟桌面）
  codexBar: {
    position: 'sticky',
    bottom: 0,
    zIndex: 15,
    marginTop: 'auto',
    paddingTop: '10px',
    paddingBottom: '2px',
    backgroundColor: tokens.colorNeutralBackground1,
    display: 'flex',
    alignItems: 'center',
    gap: '8px',
    flexWrap: 'wrap',
  },
  codexItemWrap: {
    position: 'relative',
    display: 'inline-flex',
    alignItems: 'center',
    '@media (max-width: 640px)': {
      position: 'static',
    },
  },
  codexBtn: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    height: '32px',
    padding: '0 11px',
    borderRadius: '7px',
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground1,
    color: tokens.colorNeutralForeground2,
    fontSize: '13px',
    fontFamily: 'inherit',
    fontVariantNumeric: 'tabular-nums',
    cursor: 'pointer',
    whiteSpace: 'nowrap',
    transitionProperty: 'border-color, color, background-color',
    transitionDuration: '140ms',
    ':hover': {
      borderTopColor: tokens.colorNeutralStroke1,
      borderRightColor: tokens.colorNeutralStroke1,
      borderBottomColor: tokens.colorNeutralStroke1,
      borderLeftColor: tokens.colorNeutralStroke1,
      color: tokens.colorNeutralForeground1,
      backgroundColor: tokens.colorNeutralBackground2,
    },
  },
  codexBtnActive: {
    borderTopColor: tokens.colorBrandStroke1,
    borderRightColor: tokens.colorBrandStroke1,
    borderBottomColor: tokens.colorBrandStroke1,
    borderLeftColor: tokens.colorBrandStroke1,
    color: tokens.colorBrandForeground1,
    backgroundColor: tokens.colorBrandBackground2,
  },
  codexSelectWrap: {
    display: 'inline-flex',
    alignItems: 'center',
    '& select': {
      height: '32px',
      minHeight: '32px',
      fontSize: '13px',
      borderRadius: '7px',
      backgroundColor: tokens.colorNeutralBackground1,
      color: tokens.colorNeutralForeground2,
      borderTopColor: tokens.colorNeutralStroke2,
      borderRightColor: tokens.colorNeutralStroke2,
      borderBottomColor: tokens.colorNeutralStroke2,
      borderLeftColor: tokens.colorNeutralStroke2,
    },
  },
  codexVdGroup: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '8px',
    minHeight: '32px',
    padding: '0 11px',
    borderRadius: '7px',
    border: `1px solid ${tokens.colorBrandStroke2}`,
    backgroundColor: tokens.colorBrandBackground2,
    color: tokens.colorNeutralForeground1,
    fontSize: '13px',
    maxWidth: '100%',
  },
  codexVdText: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    minWidth: 0,
    overflow: 'hidden',
    textOverflow: 'ellipsis',
    whiteSpace: 'nowrap',
  },
  codexPopover: {
    position: 'absolute',
    left: 0,
    bottom: '38px',
    zIndex: 35,
    width: '320px',
    maxWidth: 'calc(100vw - 88px)',
    '@media (max-width: 640px)': {
      bottom: 'calc(100% + 8px)',
      width: '100%',
      maxWidth: '100%',
    },
    padding: '16px',
    borderRadius: '10px',
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke1}`,
    boxShadow: tokens.shadow28,
    display: 'flex',
    flexDirection: 'column',
    gap: '12px',
  },
  codexVdWrap: {
    position: 'static',
    display: 'inline-flex',
    alignItems: 'center',
  },
  codexVdPopover: {
    position: 'absolute',
    left: 0,
    bottom: 'calc(100% + 8px)',
    zIndex: 35,
    width: '460px',
    maxWidth: '100%',
    padding: '16px',
    borderRadius: '10px',
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke1}`,
    boxShadow: tokens.shadow28,
    display: 'flex',
    flexDirection: 'column',
    gap: '12px',
  },
  vdFrameBox: {
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    borderRadius: '8px',
    backgroundColor: tokens.colorNeutralBackground2,
    padding: '10px',
    display: 'flex',
    justifyContent: 'center',
    alignItems: 'center',
    minHeight: '140px',
  },
  vdFrameImg: {
    maxWidth: '100%',
    maxHeight: '240px',
    borderRadius: '6px',
    display: 'block',
  },
  vdActions: {
    display: 'flex',
    alignItems: 'center',
    gap: '8px',
    flexWrap: 'wrap',
  },
  vdMetaList: {
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
    fontSize: '12px',
    color: tokens.colorNeutralForeground2,
  },
  popoverHead: {
    display: 'flex',
    alignItems: 'baseline',
    justifyContent: 'space-between',
    gap: '8px',
  },
  popoverTitle: {
    fontSize: '14px',
    lineHeight: '20px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
  },
  spendFigure: {
    display: 'flex',
    alignItems: 'baseline',
    gap: '8px',
    fontVariantNumeric: 'tabular-nums',
  },
  spendNum: {
    fontSize: '26px',
    lineHeight: '32px',
    fontWeight: tokens.fontWeightSemibold,
    letterSpacing: '-0.02em',
    color: tokens.colorNeutralForeground1,
  },
  meterList: {
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
  },
  meter: {
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
  },
  meterHead: {
    display: 'flex',
    justifyContent: 'space-between',
    gap: '8px',
    fontSize: '13px',
    fontVariantNumeric: 'tabular-nums',
  },
  thinTrack: {
    height: '2px',
    borderRadius: '999px',
    backgroundColor: tokens.colorNeutralBackground4,
    overflow: 'hidden',
  },
  thinFill: {
    height: '100%',
    borderRadius: '999px',
    backgroundColor: tokens.colorBrandBackground,
  },
  thinFillWarn: {
    backgroundColor: '#9A5B13',
  },
  thinFillDanger: {
    backgroundColor: '#B83227',
  },
  hint: {
    color: tokens.colorNeutralForeground3,
    lineHeight: '1.6',
  },
  err: {
    color: tokens.colorPaletteRedForeground1,
  },
  mono: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: '12px',
    fontVariantNumeric: 'tabular-nums',
  },
  list: {
    display: 'flex',
    flexDirection: 'column',
    gap: '10px',
  },
  zoneList: {
    margin: '6px 0 0 0',
    paddingLeft: '18px',
    fontSize: '12px',
    lineHeight: '1.6',
  },
});

export function OverviewPage({
  overview,
  error,
  onRetry,
  onOpen,
  pendingCommand,
  onPendingResolved,
  onQuickPrompt,
}: {
  overview: Overview | null;
  error?: string | null;
  onRetry?: () => void;
  onOpen: (p: PageName) => void;
  pendingCommand?: PendingCommandState | null;
  onPendingResolved?: (commandId: string) => void;
  onQuickPrompt?: (text: string) => void;
}) {
  const s = useStyles();
  const bridge = useBridge();
  const [vdStatus, setVdStatus] = useState<VirtualDesktopStatus | null>(null);
  const [openTool, setOpenTool] = useState<'spend' | 'permission' | 'vd' | null>(null);
  const barRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    let alive = true;
    void bridge
      .call('vd.status', {})
      .then((st) => {
        if (alive) setVdStatus(st);
      })
      .catch(() => {
        // 虚拟桌面未就绪时忽略
      });
    return () => {
      alive = false;
    };
  }, [bridge, overview]);

  useEffect(() => {
    if (!openTool) return;
    const onPointerDown = (e: MouseEvent) => {
      if (barRef.current && !barRef.current.contains(e.target as Node)) {
        setOpenTool(null);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpenTool(null);
    };
    document.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [openTool]);

  if (error) {
    return (
      <MessageBar intent="error">
        <MessageBarBody>
          <MessageBarTitle>读取状态失败</MessageBarTitle>
          {error}
        </MessageBarBody>
        {onRetry && (
          <MessageBarActions>
            <Button size="small" onClick={onRetry}>
              重试
            </Button>
          </MessageBarActions>
        )}
      </MessageBar>
    );
  }

  if (!overview) {
    return <Spinner size="small" label="正在读取闲思近况…" />;
  }

  const o = overview;
  const pendingTotal = o.pending.escalation + o.pending.delete;
  const connText =
    o.connections.guard && o.connections.core
      ? 'Guard 与大脑已连接'
      : o.connections.guard
        ? 'Guard 已连接 · 大脑未运行'
        : '服务未连接';

  return (
    <div className={s.pageWrap}>
      {/* 按需关键告警横幅（无告警时完全隐身） */}
      <AlertsAndBreakers o={o} onOpen={onOpen} />

      {/* 极简单行生命态眉栏 */}
      <header className={s.presenceBar} data-testid="status-section">
        <div className={s.presenceLeft}>
          <LifeOrb state={o.life.state} size={40} thinking={pendingCommand != null} />
          <div className={s.presenceCopy}>
            <div className={s.presenceTitleRow}>
              <h1 className={s.lifeTitle} data-testid="life-state">
                {LIFE_LABELS[o.life.state]}
              </h1>
              <span className={s.metaLine}>
                {connText}
                {o.pre_quarantine ? ' · 预隔离开启' : ''}
              </span>
            </div>
          </div>
        </div>

        <div className={s.presenceActions} data-testid="pending-digest">
          {pendingTotal > 0 ? (
            <Button
              appearance="primary"
              size="small"
              className={s.pendingBtn}
              onClick={() => onOpen('cards')}
            >
              {pendingTotal} 项待确认（越权 {o.pending.escalation} · 删除 {o.pending.delete}）→
            </Button>
          ) : (
            <span className={s.calmHint}>暂无待确认事项</span>
          )}
        </div>
      </header>

      {/* 核心画布：以动态为主角，并将「睡觉留下的闹钟」自然写入动态末尾 */}
      <ChronicleSection
        overview={o}
        pendingCommand={pendingCommand}
        onPendingResolved={onPendingResolved}
        onQuickPrompt={onQuickPrompt}
      />

      {/* Codex 风格紧凑集成按钮条：活动模式 / 花费 / 权限 / 虚拟桌面 */}
      <div ref={barRef} className={s.codexBar} aria-label="运行控制与状态快捷栏" data-testid="codex-action-bar">
        {/* 1. 活动模式 */}
        <ActivityModeCompact mode={o.activity_mode} coreUp={o.connections.core} />

        {/* 2. 花费按钮 + 向上浮层 */}
        <div className={s.codexItemWrap}>
          <button
            type="button"
            className={mergeClasses(s.codexBtn, openTool === 'spend' && s.codexBtnActive)}
            aria-expanded={openTool === 'spend'}
            onClick={() => setOpenTool((cur) => (cur === 'spend' ? null : 'spend'))}
            data-testid="codex-spend-btn"
          >
            <Money16Regular />
            <span>
              今日 {yuan(o.spend.used.today_cny)}
              {o.spend.limits.daily.enabled ? ` / ${yuan(o.spend.limits.daily.limit_cny)}` : ''}
            </span>
            <ChevronDown12Regular />
          </button>

          {openTool === 'spend' && (
            <section className={s.codexPopover} data-testid="spend-section" aria-label="实时花费详情">
              <div className={s.popoverHead}>
                <span className={s.popoverTitle}>实时花费</span>
                <button
                  type="button"
                  className={s.textLinkBtn}
                  onClick={() => {
                    setOpenTool(null);
                    onOpen('settings');
                  }}
                >
                  调整上限
                </button>
              </div>
              <div className={s.spendFigure}>
                <span className={s.spendNum}>{yuan(o.spend.used.today_cny)}</span>
                <Text size={200} className={s.hint}>
                  {o.spend.limits.daily.enabled ? `/ ${yuan(o.spend.limits.daily.limit_cny)} 今日` : '今日'}
                </Text>
              </div>
              <div className={s.meterList}>
                <Meter label="今日" used={o.spend.used.today_cny} name="daily" o={o} />
                <Meter label="本月" used={o.spend.used.month_cny} name="monthly" o={o} />
                <Meter label="最近 1 小时" used={o.spend.used.last_hour_cny} name="hourly" o={o} />
              </div>
              <Text size={200} className={s.hint}>
                本月其中 Guard 语义审查 {yuan(o.spend.guard_review_month_cny)}
              </Text>
              <GatewayBalanceRow coreUp={o.connections.core} />
              {o.spend.override && (
                <Text size={200}>
                  临时放行中：<UntrustedText text={o.spend.override.reason} />
                  {o.spend.override.expires_at && `，到 ${formatTime(o.spend.override.expires_at)}`}
                  {o.spend.override.extra_cny !== null && `，额外 ${yuan(o.spend.override.extra_cny)}`}
                </Text>
              )}
            </section>
          )}
        </div>

        {/* 3. 权限模式按钮 + 向上浮层 */}
        <div className={s.codexItemWrap}>
          <button
            type="button"
            className={mergeClasses(s.codexBtn, openTool === 'permission' && s.codexBtnActive)}
            aria-expanded={openTool === 'permission'}
            onClick={() => setOpenTool((cur) => (cur === 'permission' ? null : 'permission'))}
            data-testid="codex-permission-btn"
          >
            <Shield16Regular />
            <span>{o.permission.mode === 'FullAccess' ? '全权限模式' : '沙箱模式'}</span>
            <ChevronDown12Regular />
          </button>

          {openTool === 'permission' && (
            <section className={s.codexPopover} data-testid="permission-section" aria-label="权限模式控制">
              <div className={s.popoverHead}>
                <span className={s.popoverTitle}>权限边界</span>
              </div>
              <PermissionModePanel permission={o.permission} fullAccessWitnessGap={o.full_access_witness_gap} />
            </section>
          )}
        </div>

        {/* 4. 虚拟桌面集成按钮 + 页内向上画中画浮层（不跳转页面） */}
        <div className={s.codexVdWrap} data-testid="virtual-desktop-section">
          {vdStatus?.active ? (
            <div className={s.codexVdGroup}>
              <span className={s.codexVdText}>
                <Desktop16Regular />
                <span data-testid="overview-vd-state">
                  {vdStatus.paused ? '已暂停（Guard 拦截中）' : '运行中'}
                </span>
                <span aria-hidden="true">·</span>
                {vdStatus.window_title ? (
                  <UntrustedText text={vdStatus.window_title} />
                ) : vdStatus.target_app ? (
                  <UntrustedText text={vdStatus.target_app} path showWarnings={false} />
                ) : (
                  '虚拟桌面'
                )}
              </span>
              <Button
                size="small"
                appearance="primary"
                aria-expanded={openTool === 'vd'}
                onClick={() => setOpenTool((cur) => (cur === 'vd' ? null : 'vd'))}
                data-testid="codex-vd-btn"
              >
                {openTool === 'vd' ? '收起画中画' : '打开画中画'}
              </Button>
            </div>
          ) : (
            <button
              type="button"
              className={mergeClasses(s.codexBtn, openTool === 'vd' && s.codexBtnActive)}
              aria-expanded={openTool === 'vd'}
              onClick={() => setOpenTool((cur) => (cur === 'vd' ? null : 'vd'))}
              data-testid="codex-vd-btn"
            >
              <Desktop16Regular />
              <span>
                虚拟桌面 · <span data-testid="overview-vd-state">未启动</span>
              </span>
              <ChevronDown12Regular />
            </button>
          )}

          {openTool === 'vd' && (
            <VirtualDesktopInlinePopover
              status={vdStatus}
              guardConnected={o.connections.guard}
              onStatusChange={setVdStatus}
              onClose={() => setOpenTool(null)}
            />
          )}
        </div>
      </div>
    </div>
  );
}

function VirtualDesktopInlinePopover({
  status,
  guardConnected,
  onStatusChange,
  onClose,
}: {
  status: VirtualDesktopStatus | null;
  guardConnected: boolean;
  onStatusChange: (next: VirtualDesktopStatus) => void;
  onClose: () => void;
}) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const [frame, setFrame] = useState<VirtualDesktopFrame | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    if (!guardConnected) {
      setLoading(false);
      return;
    }
    setLoadErr(null);
    try {
      const st = await bridge.call('vd.status', {});
      onStatusChange(st);
      if (st.active) {
        const fr = await bridge.call('vd.frame', { max_width: 960 });
        setFrame(fr);
      } else {
        setFrame(null);
      }
    } catch (e) {
      setLoadErr(describeError(e));
    } finally {
      setLoading(false);
    }
  }, [bridge, guardConnected, onStatusChange]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    if (!guardConnected || !status?.active) return;
    const timer = window.setInterval(() => {
      void refresh();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [guardConnected, status?.active, refresh]);

  const active = status?.active ?? false;
  const paused = status?.paused ?? false;
  const imgSrc = resolveFrameImageSrc(frame);
  const unsupportedSurface = isUiaUnsupportedSurface(status);
  const lastActionText = formatLastActionText(status?.last_action ?? null);

  return (
    <section className={s.codexVdPopover} data-testid="vd-inline-popover" aria-label="虚拟桌面画中画">
      <div className={s.popoverHead}>
        <span className={s.popoverTitle}>
          虚拟桌面 · {!active ? '未启动' : paused ? '已暂停' : '运行中'}
        </span>
        <div className={s.vdActions}>
          <button type="button" className={s.textLinkBtn} disabled={loading || !guardConnected} onClick={() => void refresh()}>
            刷新
          </button>
          <button type="button" className={s.textLinkBtn} onClick={onClose}>
            收起
          </button>
        </div>
      </div>

      {loadErr && (
        <Text size={200} className={s.err} role="alert">
          读取虚拟桌面状态失败：{loadErr}
        </Text>
      )}

      {unsupportedSurface && (
        <MessageBar intent="warning" layout="multiline" data-testid="vd-uia-unsupported-alert">
          <MessageBarBody>
            该窗口属于自绘界面，当前无法通过无输入 UIA 操作；你可以通过下方画面查看当前状态，或在主桌面直接下新指令。
          </MessageBarBody>
        </MessageBar>
      )}

      {loading && !status ? (
        <Spinner size="tiny" label="正在读取虚拟桌面状态…" />
      ) : active ? (
        <>
          <div className={s.vdFrameBox}>
            {imgSrc ? (
              <img className={s.vdFrameImg} src={imgSrc} alt="虚拟桌面只读画面" data-testid="vd-preview-image" />
            ) : (
              <Text size={200} className={s.hint}>
                暂无可展示的只读画面帧，可点击「刷新」拉取最新帧。
              </Text>
            )}
          </div>
          <div className={s.vdMetaList}>
            {status?.window_title && (
              <div>
                窗口：<UntrustedText text={status.window_title} />
              </div>
            )}
            {lastActionText && (
              <div>
                最近动作：<UntrustedText text={lastActionText} />
              </div>
            )}
          </div>
          <div className={s.vdActions}>
            {!paused ? (
              <Button
                size="small"
                appearance="primary"
                disabled={act.busy}
                onClick={async () => {
                  const r = await act.run(() => bridge.call('vd.pause', { reason: '用户在控制台暂停虚拟桌面操作' }));
                  if (r) await refresh();
                }}
              >
                暂停 AI 操作
              </Button>
            ) : (
              <Button
                size="small"
                appearance="primary"
                disabled={act.busy}
                onClick={async () => {
                  const r = await act.run(() => bridge.call('vd.resume', {}));
                  if (r) await refresh();
                }}
              >
                恢复运行
              </Button>
            )}
            <Button
              size="small"
              appearance="secondary"
              disabled={act.busy}
              onClick={async () => {
                const r = await act.run(() => bridge.call('vd.stop', { reason: '用户在控制台强制关闭虚拟桌面' }));
                if (r) await refresh();
              }}
            >
              强制关闭虚拟桌面
            </Button>
          </div>
          {act.error && (
            <Text size={200} className={s.err} role="alert">
              操作失败：{act.error}
            </Text>
          )}
        </>
      ) : (
        <div className={s.vdFrameBox} data-testid="vd-inline-empty">
          <Text size={200} className={s.hint}>
            当前没有活跃的虚拟桌面会话。闲思操作桌面程序时会在隐藏桌面运行，绝不切换你的主桌面或抢占键鼠。
          </Text>
        </div>
      )}
    </section>
  );
}

function UntrustedParagraphs({ text }: { text: string }) {
  const s = useStyles();
  const lines = text
    .replace(/\r\n/g, '\n')
    .split('\n')
    .filter((line) => line.trim().length > 0);
  if (lines.length === 0) return <UntrustedText text={text} />;
  return (
    <div className={s.paragraphs}>
      {lines.map((line, i) => (
        <p key={i} className={s.paragraph}>
          <UntrustedText text={line} />
        </p>
      ))}
    </div>
  );
}

function isNearScrollBottom(anchor: HTMLElement | null): boolean {
  if (!anchor || typeof window === 'undefined') return true;
  let parent = anchor.parentElement;
  while (parent) {
    const style = window.getComputedStyle(parent);
    const overflowY = style.overflowY;
    if ((overflowY === 'auto' || overflowY === 'scroll') && parent.scrollHeight > parent.clientHeight + 2) {
      return parent.scrollHeight - parent.scrollTop - parent.clientHeight <= 160;
    }
    parent = parent.parentElement;
  }
  return true;
}

function P2ReasoningBlock({
  item,
}: {
  item: Extract<ProcessItem, { kind: 'reasoning' }>;
}) {
  const s = useStyles();
  const bridge = useBridge();
  const [autoTranslate] = useReasoningAutoTranslate();
  // 所有思考块无论运行中或已完成，一律默认折叠，仅在用户手动点击后展开
  const [open, setOpen] = useState(false);
  const [translatedText, setTranslatedText] = useState<string | null>(null);
  const [translatedForText, setTranslatedForText] = useState<string | null>(null);
  const [translating, setTranslating] = useState(false);
  const [translateNote, setTranslateNote] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<'translated' | 'original'>('translated');
  const inFlightTextRef = useRef<string | null>(null);

  const needsTranslate = useMemo(() => !isPredominantlyChinese(item.text), [item.text]);

  const runTranslate = useCallback(
    async (textToTranslate: string, isCancelled?: () => boolean) => {
      if (inFlightTextRef.current === textToTranslate) return;
      inFlightTextRef.current = textToTranslate;
      setTranslating(true);
      setTranslateNote(null);
      try {
        const res = await bridge.call('translate.text', { text: textToTranslate, target_lang: 'zh-CN' });
        if (isCancelled?.()) return;
        setTranslatedForText(textToTranslate);
        if (res.ok && res.translated && !res.skipped) {
          setTranslatedText(res.translated);
          setViewMode('translated');
          setTranslateNote(null);
        } else if (res.ok && res.skipped) {
          setTranslatedText(null);
          setTranslateNote(null);
        } else {
          setTranslatedText(null);
          setTranslateNote(res.message || '翻译暂不可用，已显示原文');
        }
      } catch {
        if (isCancelled?.()) return;
        setTranslatedForText(textToTranslate);
        setTranslatedText(null);
        setTranslateNote('翻译暂不可用，已显示原文');
      } finally {
        if (inFlightTextRef.current === textToTranslate) {
          inFlightTextRef.current = null;
        }
        if (!isCancelled?.()) {
          setTranslating(false);
        }
      }
    },
    [bridge],
  );

  useEffect(() => {
    if (!open || !autoTranslate || !needsTranslate || item.streaming) return;
    if (translatedForText === item.text) return;
    let cancelled = false;
    void runTranslate(item.text, () => cancelled);
    return () => {
      cancelled = true;
    };
  }, [open, autoTranslate, needsTranslate, item.streaming, item.text, translatedForText, runTranslate]);

  const hasTranslation = Boolean(translatedText && translatedForText === item.text);
  const displayText = hasTranslation && viewMode === 'translated' ? translatedText! : item.text;

  return (
    <div className={s.p2ReasoningBox} data-testid={`process-reasoning-${item.id}`}>
      <div className={s.p2ReasoningHeader}>
        <button
          type="button"
          className={s.p2ReasoningToggle}
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          data-testid={`process-reasoning-toggle-${item.id}`}
        >
          {open ? <ChevronDown12Regular /> : <ChevronRight12Regular />}
          <span>{item.streaming ? '正在思考…' : '思考'}</span>
        </button>
        {open && translating && (
          <span className={s.p2ReasoningMeta} data-testid={`reasoning-translating-${item.id}`}>
            正在翻译…
          </span>
        )}
        {open && !translating && hasTranslation && (
          <button
            type="button"
            className={s.p2ReasoningAction}
            onClick={() => setViewMode((m) => (m === 'translated' ? 'original' : 'translated'))}
            data-testid={`reasoning-translate-toggle-${item.id}`}
          >
            {viewMode === 'translated' ? '查看原文' : '查看译文'}
          </button>
        )}
        {open && !translating && !hasTranslation && translateNote && (
          <span className={s.p2ReasoningMeta} data-testid={`reasoning-translate-note-${item.id}`}>
            {translateNote}
          </span>
        )}
        {open && !translating && !hasTranslation && !translateNote && needsTranslate && !autoTranslate && !item.streaming && (
          <button
            type="button"
            className={s.p2ReasoningAction}
            onClick={() => void runTranslate(item.text)}
            data-testid={`reasoning-translate-manual-${item.id}`}
          >
            翻译为中文
          </button>
        )}
      </div>
      {open && (
        <div className={s.p2ReasoningText} data-testid={`process-reasoning-body-${item.id}`}>
          <UntrustedText text={displayText} multiline showNewlineMarkers={false} showWarnings={false} />
        </div>
      )}
    </div>
  );
}

function P2ToolItemRow({ tool }: { tool: ProcessToolItem }) {
  const s = useStyles();
  const [detailOpen, setDetailOpen] = useState(false);
  const hasDetail = Boolean(tool.argsSummary || tool.resultSummary || tool.cardId);

  return (
    <li className={s.p2ToolRow} data-testid={`process-tool-item-${tool.id}`}>
      <button
        type="button"
        className={s.p2ToolRowBtn}
        aria-expanded={hasDetail ? detailOpen : undefined}
        onClick={() => {
          if (hasDetail) setDetailOpen((v) => !v);
        }}
      >
        {hasDetail ? (detailOpen ? <ChevronDown12Regular /> : <ChevronRight12Regular />) : null}
        <span>
          <UntrustedText text={tool.label} />
        </span>
        {tool.running ? (
          <Spinner size="extra-tiny" />
        ) : (
          <span className={tool.ok === false ? s.thinkingToolErr : s.thinkingToolOk}>
            {tool.ok === false ? `失败 (${tool.resultCode})` : '完成'}
          </span>
        )}
      </button>
      {detailOpen && hasDetail && (
        <div className={s.thinkingToolBox} data-testid={`process-tool-detail-${tool.id}`}>
          <div>
            <strong>{toolLabel(tool.tool)}</strong>（{tool.tool}）
            {tool.cardId && <> · 卡片 {tool.cardId}</>}
          </div>
          {tool.argsSummary && (
            <div>
              参数：<UntrustedText text={tool.argsSummary} path />
            </div>
          )}
          {tool.resultSummary && (
            <div>
              结果：<UntrustedText text={tool.resultSummary} multiline />
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function P2ToolGroupBlock({ group }: { group: Extract<ProcessItem, { kind: 'tool_group' }> }) {
  const s = useStyles();
  const [open, setOpen] = useState(false);
  const anyRunning = group.tools.some((t) => t.running);

  return (
    <div className={s.p2ToolGroupWrap} data-testid={`process-tool-group-${group.id}`}>
      <button
        type="button"
        className={s.p2ToolGroupToggle}
        aria-expanded={open}
        onClick={() => setOpen((v) => !v)}
        data-testid={`process-tool-group-toggle-${group.id}`}
      >
        {open ? <ChevronDown12Regular /> : <ChevronRight12Regular />}
        {anyRunning && <Spinner size="extra-tiny" />}
        <span>
          <UntrustedText text={group.summary} />
        </span>
      </button>
      {open && (
        <ul className={s.p2ToolList} data-testid={`process-tool-group-list-${group.id}`}>
          {group.tools.map((t) => (
            <P2ToolItemRow key={t.id} tool={t} />
          ))}
        </ul>
      )}
    </div>
  );
}

function ChronicleSection({
  overview,
  pendingCommand,
  onPendingResolved,
  onQuickPrompt,
}: {
  overview: Overview;
  pendingCommand?: PendingCommandState | null;
  onPendingResolved?: (commandId: string) => void;
  onQuickPrompt?: (text: string) => void;
}) {
  const s = useStyles();
  const bridge = useBridge();
  const [cycles, setCycles] = useState<Cycle[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [streamByCycle, setStreamByCycle] = useState<Record<string, LiveCycleStreamState>>({});
  const bottomRef = useRef<HTMLDivElement | null>(null);
  const hasInitialScrolledRef = useRef(false);
  const lastFeedSignatureRef = useRef<string | null>(null);
  const loadSeqRef = useRef(0);

  const load = useCallback(async () => {
    const seq = ++loadSeqRef.current;
    try {
      const res = await bridge.call('journal.list', { limit: 20 });
      if (seq !== loadSeqRef.current) return;
      setCycles(res.cycles);
      setErr(null);
    } catch (e) {
      if (seq !== loadSeqRef.current) return;
      setErr(describeError(e));
    }
  }, [bridge]);

  useEffect(() => {
    void load();
  }, [load, pendingCommand?.commandId]);

  useBridgeEvent('journal.appended', () => {
    void load();
  });

  useBridgeEvent('cycle.stream', (ev) => {
    setStreamByCycle((prev) => ({
      ...prev,
      [ev.cycle_id]: applyCycleStreamEvent(prev[ev.cycle_id], ev, toolLabel),
    }));
  });

  const turns = useMemo(() => buildActivityTimeline(cycles ?? []), [cycles]);

  const matchedPendingTurn = useMemo(
    () => findMatchingTurnForPending(turns, pendingCommand),
    [turns, pendingCommand],
  );

  const pendingMatched =
    matchedPendingTurn !== null &&
    (matchedPendingTurn.replyText !== null || matchedPendingTurn.status !== 'running');

  useEffect(() => {
    if (pendingMatched && pendingCommand?.commandId) {
      onPendingResolved?.(pendingCommand.commandId);
    }
  }, [pendingMatched, pendingCommand?.commandId, onPendingResolved]);

  const showPendingEntry = pendingCommand != null && matchedPendingTurn === null;
  const hasRunningCycle = (cycles ?? []).some((c) => c.status === 'running');
  const shouldPollJournal =
    showPendingEntry || hasRunningCycle || pendingCommand != null || overview.life.state === 'awake';

  useEffect(() => {
    if (!shouldPollJournal) return;
    const timer = window.setInterval(() => {
      void load();
    }, 1500);
    return () => window.clearInterval(timer);
  }, [shouldPollJournal, load]);

  const activeRunningTurn = useMemo(() => {
    if (matchedPendingTurn?.status === 'running') return matchedPendingTurn;
    for (let i = turns.length - 1; i >= 0; i -= 1) {
      if (turns[i]!.status === 'running') return turns[i]!;
    }
    return null;
  }, [matchedPendingTurn, turns]);

  const pendingProgressText =
    pendingCommand?.phase === 'sending'
      ? '正在发送你的指令…'
      : (activeRunningTurn ? describeCycleProgress(activeRunningTurn.steps, toolLabel) : null) ??
        '已收到指令，闲思正在思考并整理回复…';

  const visibleTurns = turns;
  const coreUp = overview.connections.core;
  const alarm = overview.next_alarm;
  const timelineItems = useMemo(() => buildTimelineEntries(visibleTurns, alarm), [visibleTurns, alarm]);

  const latestTurn = visibleTurns.length > 0 ? visibleTurns[visibleTurns.length - 1]! : null;
  const latestLive = latestTurn ? streamByCycle[latestTurn.cycleId] : undefined;
  const feedSignature = cycles
    ? [
        visibleTurns.length,
        latestTurn?.cycleId ?? '',
        latestTurn?.status ?? '',
        latestTurn?.steps.length ?? 0,
        latestTurn?.replyText ?? '',
        latestLive ? `${latestLive.lastSeq}:${latestLive.entries.length}` : '',
        showPendingEntry ? `${pendingCommand?.commandId ?? ''}:${pendingCommand?.phase ?? ''}:${pendingProgressText}` : '',
        alarm ? `${alarm.cycle_id ?? ''}:${alarm.set_at ?? ''}:${alarm.at}` : '',
      ].join('|')
    : null;

  useEffect(() => {
    if (!cycles || feedSignature === null) return;
    if (!hasInitialScrolledRef.current) {
      hasInitialScrolledRef.current = true;
      lastFeedSignatureRef.current = feedSignature;
      bottomRef.current?.scrollIntoView?.({ behavior: 'auto', block: 'end' });
      return;
    }
    if (feedSignature !== lastFeedSignatureRef.current) {
      lastFeedSignatureRef.current = feedSignature;
      if (isNearScrollBottom(bottomRef.current) || showPendingEntry) {
        bottomRef.current?.scrollIntoView?.({ behavior: 'smooth', block: 'end' });
      }
    }
  }, [cycles, feedSignature, showPendingEntry]);

  return (
    <section className={s.chronicleSection} data-testid="conversation-section">
      <div className={s.sectionHead}>
        <h2 className={s.sectionHeading}>动态</h2>
      </div>

      {err && (
        <Text size={200} className={s.err} role="alert">
          读取动态纪要失败：{err}
        </Text>
      )}
      {!cycles && !err && <Spinner size="tiny" label="正在读取最近动态…" />}

      {cycles && (
        <div className={s.timelineFeed} data-testid="conversation-feed" aria-live="polite">
          {visibleTurns.length === 0 && !showPendingEntry && (
            <div className={s.emptyChronicle} data-testid="conversation-empty">
              {coreUp
                ? '暂无近期动态，闲思正在安静待命；你可以在下方留一句指令随时唤醒它。'
                : '大脑当前未运行（安全模式），恢复后即可看到自主活动与回复纪要。'}
            </div>
          )}

          {timelineItems.map((item, idx) => {
            if (item.kind === 'alarm') {
              const alarmStamp = item.stampSource ? formatTime(item.stampSource).slice(11) : '—';
              const isLast = idx === timelineItems.length - 1 && !showPendingEntry;
              return (
                <article
                  key="active-alarm"
                  className={mergeClasses(s.alarmEntry, isLast && s.alarmEntryLast)}
                  data-testid="alarm-section"
                  aria-label="下次唤醒闹钟"
                >
                  <time className={s.entryTime} data-testid="alarm-set-time">
                    {alarmStamp}
                  </time>
                  <div className={s.entryBody}>
                    <div className={s.alarmLead}>
                      <Clock16Regular />
                      <span>留好闹钟，准备休息</span>
                    </div>
                    <div className={s.alarmReason}>
                      <UntrustedText text={item.alarm.reason} multiline />
                    </div>
                    <div className={s.alarmClock}>下次醒来：{formatTime(item.alarm.at)}</div>
                  </div>
                </article>
              );
            }

            const turn = item.turn;
            const stamp = (turn.replyAt ? formatTime(turn.replyAt) : formatTime(turn.startedAt)).slice(11);
            const liveStream = turn.status === 'running' ? streamByCycle[turn.cycleId] : undefined;
            const processItems = buildCycleProcessItems(turn.steps, liveStream, toolLabel);
            const liveReplyText = turn.status === 'running' ? extractLiveStreamingReply(liveStream) : null;
            const effectiveReplyText = turn.replyText ?? liveReplyText;
            const hasProcess = processItems.length > 0;
            const summaryLine = formatProcessSummaryLine(turn, processItems);
            const runningProgress =
              turn.status === 'running' ? describeCycleProgress(turn.steps, toolLabel) ?? '闲思正在处理中…' : null;
            const isMatchedPendingRunning =
              turn.status === 'running' && matchedPendingTurn?.cycleId === turn.cycleId;

            return (
              <article key={turn.cycleId} className={s.timelineEntry} data-testid={`conversation-turn-${turn.cycleId}`}>
                <time className={s.entryTime}>{stamp}</time>
                <div className={s.entryBody}>
                  {turn.wakeSource === 'user_command' && turn.userText ? (
                    <div className={s.userNote} data-testid={`conversation-user-${turn.cycleId}`}>
                      <span className={s.userNoteLabel}>你的指令</span>
                      <div className={s.userNoteText}>
                        <UntrustedParagraphs text={turn.userText} />
                      </div>
                    </div>
                  ) : turn.userText ? (
                    <div className={s.wakeCue}>
                      <span className={s.wakeSourceTag}>{WAKE_SOURCE_LABELS[turn.wakeSource]}</span>
                      <span aria-hidden="true">·</span>
                      <UntrustedText text={turn.userText} />
                    </div>
                  ) : null}

                  {/* P2 严格「上过程、下回复」：交错时间流始终可见，不再用外层总折叠盖子吞掉中间工具行与阶段短句 */}
                  {hasProcess && (
                    <div className={s.p2BlockWrap} data-testid={`process-section-${turn.cycleId}`}>
                      <div className={s.p2SummaryLine} data-testid={`process-summary-${turn.cycleId}`}>
                        {summaryLine}
                      </div>
                      <div className={s.thinkingPanel} data-testid={`thinking-panel-${turn.cycleId}`}>
                        {processItems.map((pItem) => {
                          if (pItem.kind === 'reasoning') {
                            return <P2ReasoningBlock key={pItem.id} item={pItem} />;
                          }
                          if (pItem.kind === 'thought') {
                            return (
                              <div
                                key={pItem.id}
                                className={s.p2ThoughtProse}
                                data-testid={`process-thought-${pItem.id}`}
                              >
                                <SafeMarkdown text={pItem.text} />
                              </div>
                            );
                          }
                          return <P2ToolGroupBlock key={pItem.id} group={pItem} />;
                        })}
                        <div className={s.thinkingFootnote}>
                          周期 {turn.cycleId} · 花费 {yuan(turn.costCny)}
                          {turn.alarmSet && (
                            <>
                              {' · 定闹钟 '}
                              {formatTime(turn.alarmSet.at)}（<UntrustedText text={turn.alarmSet.reason} />）
                            </>
                          )}
                        </div>
                      </div>
                    </div>
                  )}

                  {/* 最终回复永远在最下方，经 SafeMarkdown 实时逐字流式渲染 */}
                  <div className={s.replyProse} data-testid={`conversation-reply-${turn.cycleId}`}>
                    {effectiveReplyText ? (
                      <SafeMarkdown text={effectiveReplyText} />
                    ) : turn.status === 'running' ? (
                      <span
                        className={s.thinkingRow}
                        data-testid={isMatchedPendingRunning ? 'conversation-pending-status' : undefined}
                      >
                        <Spinner size="extra-tiny" />
                        <span>
                          <UntrustedText text={runningProgress ?? '闲思正在处理中…'} />
                        </span>
                      </span>
                    ) : turn.status === 'yielded' ? (
                      <Text className={s.hint}>你在打游戏时已自动让路并暂存进度。</Text>
                    ) : turn.status === 'interrupted' ? (
                      <Text className={s.hint}>本轮行动已中断。</Text>
                    ) : turn.status === 'failed' ? (
                      <Text className={s.hint}>本轮周期执行失败。</Text>
                    ) : (
                      <Text className={s.hint}>本次周期未产生文本回复。</Text>
                    )}
                  </div>
                </div>
              </article>
            );
          })}

          {showPendingEntry && (
            <article className={s.timelineEntry} data-testid="conversation-pending">
              <time className={s.entryTime}>此刻</time>
              <div className={s.entryBody}>
                <div className={s.userNote}>
                  <span className={s.userNoteLabel}>你的指令</span>
                  <div className={s.userNoteText}>
                    <UntrustedParagraphs text={pendingCommand.text} />
                  </div>
                </div>
                <div className={s.thinkingRow} data-testid="conversation-pending-status">
                  <Spinner size="tiny" />
                  <span>
                    <UntrustedText text={pendingProgressText} />
                  </span>
                </div>
              </div>
            </article>
          )}

          {!alarm && (
            <article
              className={mergeClasses(s.alarmEntry, s.alarmEntryLast)}
              data-testid="alarm-section"
              aria-label="下次唤醒闹钟"
            >
              <time className={s.entryTime} data-testid="alarm-set-time">
                —
              </time>
              <div className={s.entryBody}>
                <div className={s.alarmLead}>
                  <Clock16Regular />
                  <span>下次唤醒</span>
                </div>
                <Text size={200} className={s.hint}>
                  {overview.life.state === 'awake'
                    ? '正醒着，这个周期结束时会定下下一个闹钟。'
                    : overview.activity_mode === 'paused' || overview.activity_mode === 'respond_only'
                      ? '不自主唤醒（暂停或仅响应）。'
                      : overview.spend.autonomous_paused
                        ? '花费触顶，自主唤醒已暂停。'
                        : '当前没有设定闹钟。'}
                </Text>
              </div>
            </article>
          )}

          <div ref={bottomRef} />
        </div>
      )}

      {onQuickPrompt && coreUp && (
        <div className={s.quickBar} data-testid="quick-prompts">
          <span className={s.quickLabel}>顺手吩咐：</span>
          {QUICK_PROMPTS.map((prompt) => (
            <button key={prompt} type="button" className={s.quickLink} onClick={() => onQuickPrompt(prompt)}>
              {prompt}
            </button>
          ))}
        </div>
      )}
    </section>
  );
}

function GatewayBalanceRow({ coreUp }: { coreUp: boolean }) {
  const s = useStyles();
  const bridge = useBridge();
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<ModelsBalanceResult | null>(null);

  const query = async () => {
    if (!coreUp || busy) return;
    setBusy(true);
    try {
      const r = await bridge.call('models.balance', { tier: 'main' });
      setRes(r);
    } catch {
      setRes({ ok: false, supported: false, message: '该网关未提供余额接口' });
    } finally {
      setBusy(false);
    }
  };

  const formatBal = (r: ModelsBalanceResult) => {
    const curr = (r.currency ?? 'CNY').toUpperCase();
    if (curr === 'CNY' || curr === 'RMB') return yuan(r.balance ?? r.balance_cny ?? 0);
    const orig = r.balance != null ? `${curr} ${r.balance.toFixed(2)}` : '';
    const approx = r.balance_cny != null ? `（约 ${yuan(r.balance_cny)}）` : '';
    return `${orig}${approx}`.trim();
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: '4px', marginTop: '4px' }} data-testid="overview-gateway-balance">
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '8px' }}>
        <Text size={200} className={s.hint}>
          网关实测余额
        </Text>
        <button
          type="button"
          className={s.popoverAction}
          disabled={!coreUp || busy}
          onClick={() => void query()}
          data-testid="overview-check-balance-btn"
        >
          {busy ? '查询中…' : res ? '刷新余额' : '查询余额'}
        </button>
      </div>
      {res && (
        res.ok ? (
          <Text size={200} data-testid="overview-gateway-balance-value">
            {formatBal(res)}
          </Text>
        ) : (
          <Text size={200} className={s.hint} data-testid="overview-gateway-balance-hint">
            <UntrustedText text={res.message || '该网关未提供余额接口'} />
          </Text>
        )
      )}
    </div>
  );
}

function Meter({ label, used, name, o }: { label: string; used: number; name: SpendThresholdName; o: Overview }) {
  const s = useStyles();
  const t = o.spend.limits[name];
  const capped = o.spend.capped.includes(name);
  const ratio = t.enabled && t.limit_cny > 0 ? Math.min(1, used / t.limit_cny) : 0;
  return (
    <div className={s.meter} data-testid={`meter-${name}`}>
      <div className={s.meterHead}>
        <span>
          {label} {yuan(used)}
        </span>
        <span className={capped ? s.err : s.hint}>
          {t.enabled ? `${THRESHOLD_LABELS[name]} ${yuan(t.limit_cny)}` : `${THRESHOLD_LABELS[name]}：已关闭`}
          {capped && '（已触顶）'}
        </span>
      </div>
      {t.enabled && (
        <div className={s.thinTrack}>
          <div
            className={mergeClasses(
              s.thinFill,
              capped ? s.thinFillDanger : ratio >= 0.8 ? s.thinFillWarn : undefined,
            )}
            style={{ width: `${Math.max(ratio * 100, used > 0 ? 3 : 0)}%` }}
          />
        </div>
      )}
    </div>
  );
}

function ActivityModeCompact({ mode, coreUp }: { mode: ActivityMode; coreUp: boolean }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  return (
    <div className={s.codexSelectWrap}>
      <Select
        size="small"
        value={mode}
        disabled={!coreUp || act.busy}
        aria-label="活动模式"
        title={ACTIVITY_HINTS[mode]}
        onChange={(_, d) => void act.run(() => bridge.call('activity.set', { mode: d.value as ActivityMode }))}
      >
        {(Object.keys(ACTIVITY_LABELS) as ActivityMode[]).map((m) => (
          <option key={m} value={m}>
            {ACTIVITY_LABELS[m]}
          </option>
        ))}
      </Select>
      {act.error && (
        <Text size={200} className={s.err} role="alert">
          {act.error}
        </Text>
      )}
    </div>
  );
}

function AlertsAndBreakers({ o, onOpen }: { o: Overview; onOpen: (p: PageName) => void }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const [verify, setVerify] = useState<IntegrityVerifyResult | null>(null);
  const [baselineOpen, setBaselineOpen] = useState(false);

  const openBaselineModal = async () => {
    setBaselineOpen(true);
    const r = await act.run(() => bridge.call('integrity.verify', {}));
    if (r) setVerify(r);
  };

  const acceptFromModal = async () => {
    const r = await act.run(() => bridge.call('integrity.accept', {}));
    if (r) setBaselineOpen(false);
  };

  const hasForged = o.witness?.forged_detected === true;
  const hasUacIssue = o.uac_baseline?.compliant === false;
  const hasServiceAlert = Boolean(o.guard_service_alert);
  const hasWitnessGap = o.full_access_witness_gap === true && o.permission.mode === 'FullAccess';

  const items =
    o.breakers.length +
    o.alerts.length +
    (o.permission.integrity_locked ? 1 : 0) +
    (o.spend.capped.length > 0 ? 1 : 0) +
    (o.life.state === 'safe_mode' ? 1 : 0) +
    (hasForged ? 1 : 0) +
    (hasUacIssue ? 1 : 0) +
    (hasServiceAlert ? 1 : 0) +
    (hasWitnessGap ? 1 : 0);

  if (items === 0) return null;

  return (
    <div className={s.list} data-testid="alerts">
      {hasServiceAlert && (
        <MessageBar intent="error" layout="multiline" data-testid="guard-service-alert">
          <MessageBarBody>
            <MessageBarTitle>Guard Windows 服务异常</MessageBarTitle>
            <UntrustedText text={o.guard_service_alert!} />
          </MessageBarBody>
        </MessageBar>
      )}
      {hasForged && (
        <MessageBar intent="error" layout="multiline" data-testid="forged-witness-alert">
          <MessageBarBody>
            <MessageBarTitle>安全警报：检测到伪造的事件日志见证条目</MessageBarTitle>
            Windows「应用程序」事件日志中出现未通过 Guard 服务独占 MAC 验签的伪造见证记录。真链头
            {o.audit_head && (
              <>
                （
                <span className={s.mono} data-testid="audit-head">
                  #{o.audit_head.seq} · {o.audit_head.short_hash}
                </span>
                ）
              </>
            )}
            未被污染，但说明本机存在试图伪造或干扰审计见证的进程，请立即排查。
          </MessageBarBody>
        </MessageBar>
      )}
      {hasUacIssue && (
        <MessageBar intent="warning" layout="multiline" data-testid="uac-baseline-alert">
          <MessageBarBody>
            <MessageBarTitle>UAC 基线未达标：提权确认防护降级</MessageBarTitle>
            当前系统未启用「始终通知 + 安全桌面」，高敏提权确认窗口可能被同用户低权限进程干扰。请手动打开：<strong>控制面板 → 用户账户 → 更改用户账户控制设置</strong>，将滑块调至<strong>始终通知</strong>（Guard 绝不会擅自修改你的系统注册表）。
          </MessageBarBody>
        </MessageBar>
      )}
      {hasWitnessGap && (
        <MessageBar intent="warning" layout="multiline" data-testid="full-access-witness-gap">
          <MessageBarBody>
            <MessageBarTitle>全权限已开启，但尚未配置机外 HTTPS 见证</MessageBarTitle>
            当前仅依赖本机 Windows 事件日志见证；建议配置机外推送地址（Bark / Server酱 / ntfy）以防本机回滚。
          </MessageBarBody>
          <MessageBarActions>
            <Button size="small" onClick={() => onOpen('settings')}>
              去配置机外见证
            </Button>
          </MessageBarActions>
        </MessageBar>
      )}
      {o.life.state === 'safe_mode' && (
        <MessageBar intent="error">
          <MessageBarBody>
            <MessageBarTitle>安全模式</MessageBarTitle>
            大脑反复崩溃，现在只运行 Shell 和 Guard，不跑 AI。可以从托盘菜单「退出安全模式」。
          </MessageBarBody>
        </MessageBar>
      )}
      {o.permission.integrity_locked && (
        <MessageBar intent="error" layout="multiline" data-testid="integrity-lock-banner">
          <MessageBarBody>
            <MessageBarTitle>完整性锁定</MessageBarTitle>
            Guard 发现配置或审计记录对不上，已锁定所有工具调用。原因：{lockReasonLabel(o.permission.lock_reason)}（代码：
            <UntrustedText text={o.permission.lock_reason ?? '未知'} />）
            {verify && (
              <div>
                核对结果：审计 {verify.audit}
                {verify.intents ? `，意图 ${verify.intents}` : ''}，配置 {verify.config}
              </div>
            )}
            <div>核对配置基线并确认无误后，可解锁（服务模式下将弹出一次 Windows UAC 确认窗口）。</div>
          </MessageBarBody>
          <MessageBarActions>
            <Button onClick={() => void openBaselineModal()}>查看配置基线并确认解锁</Button>
            <Button onClick={() => void act.run(() => bridge.call('integrity.verify', {})).then((r) => r && setVerify(r))}>重新核对</Button>
            <Button appearance="primary" onClick={() => void act.run(() => bridge.call('integrity.accept', {}))}>
              接受当前配置并解锁
            </Button>
          </MessageBarActions>
        </MessageBar>
      )}
      {o.breakers.map((b) => (
        <MessageBar key={b.name} intent="error" layout="multiline">
          <MessageBarBody>
            <MessageBarTitle>熔断：{BREAKER_LABELS[b.name] ?? '未知熔断'}</MessageBarTitle>
            <KeyValues
              testId={`breaker-${b.name}`}
              items={[
                ['名字', <UntrustedText text={b.name} path showWarnings={false} data-testid="breaker-name" />],
                ['时间', <span data-testid="breaker-time">{b.tripped_at ? formatTime(b.tripped_at) : '（Guard 没有给出）'}</span>],
                ['原因', b.reason ? <UntrustedText text={b.reason} data-testid="breaker-reason" /> : <span data-testid="breaker-reason">（Guard 没有给出）</span>],
              ]}
            />
            熔断期间相关动作一律拒绝，复位后恢复。
          </MessageBarBody>
          <MessageBarActions>
            <Button onClick={() => void act.run(() => bridge.call('breakers.reset', { name: b.name }))}>复位</Button>
          </MessageBarActions>
        </MessageBar>
      ))}
      {o.spend.capped.length > 0 && (
        <MessageBar intent="warning">
          <MessageBarBody>
            <MessageBarTitle>花费触顶</MessageBarTitle>
            {o.spend.capped.map((c) => THRESHOLD_LABELS[c]).join('、')}已到。
            {o.spend.override ? '临时放行中，自主唤醒继续。' : '自主唤醒已暂停；你的指令照常执行（照常计费）。可以在「设置」里调高上限或临时放行。'}
          </MessageBarBody>
        </MessageBar>
      )}
      {o.alerts.map((a) => (
        <MessageBar
          key={a.id}
          intent={a.kind === 'free_zone_size_warning' ? 'info' : 'warning'}
          layout={a.kind === 'free_zone_size_warning' ? 'multiline' : 'auto'}
          data-testid={a.kind === 'free_zone_size_warning' ? 'free-zone-size-warning' : undefined}
        >
          <MessageBarBody>
            <MessageBarTitle>
              {ALERT_LABELS[a.kind] ?? a.kind} · {formatTime(a.at)}
            </MessageBarTitle>
            {a.kind === 'free_zone_size_warning' && (
              <div>自由区占用空间已超过 20 GB，建议在方便时整理或清理旧的实验文件（闲思不会擅自删除）。</div>
            )}
            <UntrustedText text={a.message} />
          </MessageBarBody>
          <MessageBarActions>
            <Button size="small" onClick={() => void act.run(() => bridge.call('alerts.ack', { alert_id: a.id }))}>
              知道了
            </Button>
          </MessageBarActions>
        </MessageBar>
      ))}
      {act.error && (
        <Text className={s.err} role="alert">
          {act.error}
        </Text>
      )}

      {baselineOpen && (
        <Dialog open modalType="alert" onOpenChange={(_, d) => !d.open && setBaselineOpen(false)}>
          <DialogSurface data-testid="integrity-baseline-dialog">
            <DialogBody>
              <DialogTitle>核对配置基线并确认解锁</DialogTitle>
              <DialogContent>
                <div className={s.list}>
                  {!verify && act.busy && <Spinner size="small" label="正在向 Guard 读取配置基线…" />}
                  {verify && (
                    <>
                      <KeyValues
                        items={[
                          ['锁定原因', `${lockReasonLabel(verify.lock_reason ?? o.permission.lock_reason)}（${verify.lock_reason ?? o.permission.lock_reason ?? '—'}）`],
                          ['审计 / 意图 / 配置', `${verify.audit} / ${verify.intents ?? 'ok'} / ${verify.config}`],
                          ['综合配置哈希', <span className={s.mono} data-testid="baseline-config-hash">{verify.config_hash ?? '—'}</span>],
                          verify.config_summary && ['自动规则数', String(verify.config_summary.auto_rules_count)],
                          verify.config_summary && ['审查模型', verify.config_summary.reviewer_configured ? '已配置' : '未配置'],
                          verify.config_summary && [
                            '机外见证',
                            verify.config_summary.witness_configured ? `已配置（${verify.config_summary.witness_mode}）` : '未配置',
                          ],
                          verify.config_summary && ['当前模式', verify.config_summary.mode === 'FullAccess' ? '全权限' : '沙箱'],
                        ]}
                      />
                      {verify.config_summary && (
                        <div>
                          <Text weight="semibold" size={200}>
                            分区路径摘要
                          </Text>
                          <ul className={s.zoneList}>
                            <li>
                              禁区（Z0）：{verify.config_summary.zones.forbidden.length > 0 ? <UntrustedText text={verify.config_summary.zones.forbidden.join('；')} path /> : '—'}
                            </li>
                            <li>
                              闲思自身路径：{verify.config_summary.zones.self_paths.length > 0 ? <UntrustedText text={verify.config_summary.zones.self_paths.join('；')} path /> : '—'}
                            </li>
                            <li>
                              只读区（Z1）：{verify.config_summary.zones.read_only.length > 0 ? <UntrustedText text={verify.config_summary.zones.read_only.join('；')} path /> : '—'}
                            </li>
                            <li>
                              托管区（Z2）：{verify.config_summary.zones.managed.length > 0 ? <UntrustedText text={verify.config_summary.zones.managed.join('；')} path /> : '—'}
                            </li>
                            <li>
                              自由区（Z3）：{verify.config_summary.zones.free.length > 0 ? <UntrustedText text={verify.config_summary.zones.free.join('；')} path /> : '—'}
                            </li>
                          </ul>
                        </div>
                      )}
                      <Text size={200} className={s.hint}>
                        点击确认后将登记当前配置基线并解锁；服务模式下将弹出一次 Windows UAC 确认窗口（Xiansi.Confirm）。
                      </Text>
                    </>
                  )}
                  {act.error && (
                    <Text size={200} className={s.err} role="alert">
                      {act.error}
                    </Text>
                  )}
                </div>
              </DialogContent>
              <DialogActions>
                <Button onClick={() => setBaselineOpen(false)}>取消</Button>
                <Button appearance="primary" disabled={act.busy} onClick={() => void acceptFromModal()}>
                  确认基线并解锁
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
    </div>
  );
}
