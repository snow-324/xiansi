import { Button, Checkbox, makeStyles, mergeClasses, Spinner, Text, Textarea, tokens } from '@fluentui/react-components';
import { Send16Regular } from '@fluentui/react-icons';
import { useEffect, useRef, useState } from 'react';
import { useAction, useBridge } from '../bridge/react';
import type { ActivityMode } from '../bridge/contract';

export interface PendingCommandState {
  text: string;
  sentAt: string;
  commandId: string | null;
  phase: 'sending' | 'thinking';
}

export interface CommandDraftRequest {
  text: string;
  seq: number;
}

const useStyles = makeStyles({
  wrap: {
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
  },
  // 轻量指令条：纯白纸面、1px 细边与克制微投影
  bar: {
    display: 'flex',
    alignItems: 'flex-end',
    gap: '8px',
    padding: '6px 8px 6px 12px',
    borderRadius: '10px',
    border: `1px solid ${tokens.colorNeutralStroke1}`,
    backgroundColor: tokens.colorNeutralBackground1,
    boxShadow: '0 1px 2px rgba(17, 24, 39, 0.04)',
    transitionProperty: 'border-color, box-shadow',
    transitionDuration: '140ms',
    ':focus-within': {
      borderTopColor: tokens.colorBrandStroke1,
      borderRightColor: tokens.colorBrandStroke1,
      borderBottomColor: tokens.colorBrandStroke1,
      borderLeftColor: tokens.colorBrandStroke1,
      boxShadow: '0 0 0 2px rgba(31, 92, 78, 0.12)',
    },
  },
  barDanger: {
    borderTopColor: tokens.colorPaletteDarkOrangeBorderActive,
    borderRightColor: tokens.colorPaletteDarkOrangeBorderActive,
    borderBottomColor: tokens.colorPaletteDarkOrangeBorderActive,
    borderLeftColor: tokens.colorPaletteDarkOrangeBorderActive,
  },
  input: {
    flexGrow: 1,
    minWidth: 0,
    border: 'none',
    backgroundColor: 'transparent',
    '::after': {
      display: 'none',
    },
    '& textarea': {
      fontSize: '14px',
      lineHeight: '22px',
      minHeight: '32px',
      maxHeight: '112px',
      backgroundColor: 'transparent',
      paddingLeft: '4px',
      paddingRight: '4px',
    },
  },
  sendBtn: {
    flexShrink: 0,
    minHeight: '32px',
    borderRadius: '6px',
    paddingLeft: '14px',
    paddingRight: '14px',
  },
  subRow: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '12px',
    flexWrap: 'wrap',
    paddingLeft: '2px',
    paddingRight: '2px',
  },
  leftControls: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    flexWrap: 'wrap',
  },
  deleteCheck: {
    fontSize: '12px',
    color: tokens.colorNeutralForeground3,
  },
  hint: {
    fontSize: '11px',
    color: tokens.colorNeutralForeground3,
  },
  statusRow: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    color: tokens.colorBrandForeground1,
    fontSize: '12px',
  },
  pauseCue: {
    fontSize: '11px',
    color: tokens.colorPaletteDarkOrangeForeground1,
  },
  err: {
    fontSize: '12px',
    color: tokens.colorPaletteRedForeground1,
  },
});

/**
 * 底部轻量指令条：作为自主数字生命的低噪介入入口，回复直接融入总览动态时间线。
 * 「暂停」状态下照常可用；勾选「这是删除指令」时先通过审批管道向 Guard 建立删除票据。
 */
export function CommandBox({
  coreUp,
  activityMode,
  draftRequest,
  pendingCommand,
  onCommandSubmitted,
  onCommandAccepted,
  onCommandFailed,
}: {
  coreUp: boolean;
  activityMode?: ActivityMode;
  draftRequest?: CommandDraftRequest | null;
  pendingCommand?: PendingCommandState | null;
  onCommandSubmitted?: (text: string) => void;
  onCommandAccepted?: (text: string, commandId: string) => void;
  onCommandFailed?: () => void;
}) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();
  const [text, setText] = useState('');
  const [isDelete, setIsDelete] = useState(false);
  const [sentInfo, setSentInfo] = useState<string | null>(null);
  const inputRef = useRef<HTMLTextAreaElement | null>(null);

  useEffect(() => {
    if (!draftRequest) return;
    setText(draftRequest.text);
    setSentInfo(null);
    inputRef.current?.focus();
  }, [draftRequest]);

  async function send() {
    const trimmed = text.trim();
    if (!trimmed || act.busy) return;
    setSentInfo(null);
    onCommandSubmitted?.(trimmed);

    const res = await act.run(async () => {
      let ticketId: string | undefined;
      if (isDelete) {
        const t = await bridge.call('tickets.create', { source: 'console', text: trimmed });
        ticketId = t.ticket_id;
      }
      const r = await bridge.call('command.send', ticketId ? { text: trimmed, ticket_id: ticketId } : { text: trimmed });
      return { r, ticketId };
    });

    if (res) {
      setText('');
      setIsDelete(false);
      setSentInfo(res.ticketId ? `已发送（附带删除票据 ${res.ticketId}）` : '已发送，闲思正在整理回复…');
      onCommandAccepted?.(trimmed, res.r.command_id);
    } else {
      onCommandFailed?.();
    }
  }

  const disabled = !coreUp || act.busy;
  const isWaitingReply = pendingCommand != null && !act.busy;

  return (
    <div className={s.wrap}>
      <div className={mergeClasses(s.bar, isDelete && s.barDanger)}>
        <Textarea
          ref={inputRef}
          className={s.input}
          appearance="filled-lighter"
          aria-label="指令"
          placeholder={
            !coreUp
              ? '大脑当前未运行（安全模式）'
              : activityMode === 'paused'
                ? '暂停中，留条或指令仍照常执行…'
                : '给闲思留句话或下达指令…'
          }
          value={text}
          disabled={disabled}
          resize="none"
          rows={1}
          onChange={(_, d) => setText(d.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) {
              e.preventDefault();
              void send();
            }
          }}
        />
        <Button
          className={s.sendBtn}
          appearance="primary"
          icon={act.busy ? <Spinner size="extra-tiny" /> : <Send16Regular />}
          disabled={disabled || !text.trim()}
          onClick={() => void send()}
        >
          {act.busy ? '发送中' : '发送'}
        </Button>
      </div>

      <div className={s.subRow}>
        <div className={s.leftControls}>
          <Checkbox
            className={s.deleteCheck}
            size="medium"
            checked={isDelete}
            disabled={disabled}
            onChange={(_, d) => setIsDelete(Boolean(d.checked))}
            title="勾选后会先向 Guard 开具删除指令票据，闲思据票据生成待确认删除卡片，仍须由你最终确认"
            label="这是删除指令"
          />
          {isDelete && <span className={s.hint}>将向 Guard 开具删除票据，由你确认后才执行</span>}
          {activityMode === 'paused' && <span className={s.pauseCue}>暂停中：你的指令照常执行</span>}
        </div>

        <div className={s.leftControls}>
          {act.busy ? (
            <span className={s.statusRow} role="status" data-testid="command-sending-status">
              <Spinner size="extra-tiny" />
              <span>正在发送…</span>
            </span>
          ) : isWaitingReply ? (
            <span className={s.statusRow} role="status" data-testid="command-sending-status">
              <Spinner size="extra-tiny" />
              <span>{sentInfo ?? '已发送，闲思正在整理回复…'}</span>
            </span>
          ) : sentInfo ? (
            <span className={s.statusRow} role="status">
              {sentInfo}
            </span>
          ) : (
            <span className={s.hint}>Ctrl+Enter 发送</span>
          )}
          {act.error && (
            <Text className={s.err} role="alert">
              {act.error}
            </Text>
          )}
        </div>
      </div>
    </div>
  );
}
