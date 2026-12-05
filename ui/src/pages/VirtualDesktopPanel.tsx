import {
  Badge,
  Button,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Spinner,
  Switch,
  Text,
  tokens,
} from '@fluentui/react-components';
import { useCallback, useEffect, useState } from 'react';
import type { Overview, VirtualDesktopActionInfo, VirtualDesktopFrame, VirtualDesktopStatus } from '../bridge/contract';
import { useAction, useBridge } from '../bridge/react';
import { KeyValues, Section } from '../components/Section';
import { formatTime } from '../format';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  col: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalL },
  row: { display: 'flex', gap: tokens.spacingHorizontalS, alignItems: 'center', flexWrap: 'wrap' },
  spacer: { flexGrow: 1 },
  hint: { color: tokens.colorNeutralForeground3 },
  err: { color: tokens.colorPaletteRedForeground1 },
  mono: { fontFamily: tokens.fontFamilyMonospace, overflowWrap: 'anywhere' },
  previewWrap: {
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    borderRadius: tokens.borderRadiusLarge,
    backgroundColor: tokens.colorNeutralBackground3,
    padding: tokens.spacingHorizontalM,
    display: 'flex',
    justifyContent: 'center',
    alignItems: 'center',
    minHeight: '300px',
  },
  previewImg: {
    maxWidth: '100%',
    maxHeight: '540px',
    borderRadius: tokens.borderRadiusMedium,
    boxShadow: tokens.shadow4,
    display: 'block',
  },
});

const POLL_INTERVAL_MS = 1500;

type GuardVirtualDesktopFrame = VirtualDesktopFrame & {
  has_frame?: boolean;
  image_data_url?: string | null;
};

export function resolveFrameImageSrc(frame: VirtualDesktopFrame | null): string | null {
  if (!frame) return null;
  const f = frame as GuardVirtualDesktopFrame;
  const isAvailable = f.available ?? f.has_frame;
  if (!isAvailable) return null;
  const directUrl = f.image_data_url ?? f.data_url;
  if (directUrl && directUrl.startsWith('data:image/')) {
    return directUrl;
  }
  if (f.image_base64) {
    const mime = f.mime_type && f.mime_type.startsWith('image/') ? f.mime_type : 'image/png';
    return `data:${mime};base64,${f.image_base64}`;
  }
  return null;
}

export function isUiaUnsupportedSurface(status: VirtualDesktopStatus | null): boolean {
  if (!status) return false;
  if (status.last_error === 'uia_unsupported_surface') return true;
  if (typeof status.last_action === 'string') {
    return status.last_action.includes('uia_unsupported_surface');
  }
  if (status.last_action && typeof status.last_action === 'object') {
    return status.last_action.error_code === 'uia_unsupported_surface';
  }
  return false;
}

export function formatLastActionText(lastAction: VirtualDesktopActionInfo | string | null): string | null {
  if (!lastAction) return null;
  if (typeof lastAction === 'string') return lastAction;
  const parts: string[] = [];
  if (lastAction.tool) parts.push(lastAction.tool);
  if (lastAction.action) parts.push(lastAction.action);
  if (lastAction.element_id) parts.push(`#${lastAction.element_id}`);
  if (lastAction.status) parts.push(`[${lastAction.status}]`);
  if (lastAction.error_code) parts.push(lastAction.error_code);
  if (lastAction.summary) parts.push(lastAction.summary);
  return parts.length > 0 ? parts.join(' · ') : null;
}

export function VirtualDesktopPanel({ overview }: { overview: Overview | null }) {
  const s = useStyles();
  const bridge = useBridge();
  const act = useAction();

  const [status, setStatus] = useState<VirtualDesktopStatus | null>(null);
  const [frame, setFrame] = useState<VirtualDesktopFrame | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [autoPoll, setAutoPoll] = useState(true);

  const guardConnected = overview?.connections.guard ?? true;

  const refresh = useCallback(async () => {
    setLoadErr(null);
    try {
      const st = await bridge.call('vd.status', {});
      setStatus(st);
      if (st.active) {
        const fr = await bridge.call('vd.frame', { max_width: 1280 });
        setFrame(fr);
      } else {
        setFrame(null);
      }
    } catch (e) {
      setLoadErr(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, [bridge]);

  useEffect(() => {
    if (!guardConnected) {
      setLoading(false);
      return;
    }
    void refresh();
  }, [guardConnected, refresh]);

  useEffect(() => {
    if (!guardConnected || !autoPoll || !status?.active) return;
    const timer = window.setInterval(() => {
      void refresh();
    }, POLL_INTERVAL_MS);
    return () => window.clearInterval(timer);
  }, [guardConnected, autoPoll, status?.active, refresh]);

  const handlePause = async () => {
    const res = await act.run(() => bridge.call('vd.pause', { reason: '用户在控制台暂停虚拟桌面操作' }));
    if (res) await refresh();
  };

  const handleResume = async () => {
    const res = await act.run(() => bridge.call('vd.resume', {}));
    if (res) await refresh();
  };

  const handleStop = async () => {
    const res = await act.run(() => bridge.call('vd.stop', { reason: '用户在控制台强制关闭虚拟桌面' }));
    if (res) await refresh();
  };

  const active = status?.active ?? false;
  const paused = status?.paused ?? false;
  const imgSrc = resolveFrameImageSrc(frame);
  const unsupportedSurface = isUiaUnsupportedSurface(status);
  const lastActionText = formatLastActionText(status?.last_action ?? null);

  return (
    <div className={s.col} data-testid="virtual-desktop-panel">
      <Section
        title="虚拟桌面只读画中画"
        testId="vd-control-section"
        actions={
          <div className={s.row}>
            <Badge
              appearance="filled"
              color={!active ? 'subtle' : paused ? 'warning' : 'success'}
              data-testid="vd-status-badge"
            >
              {!active ? '未启动' : paused ? '已暂停' : '运行中'}
            </Badge>
            {active && !paused && (
              <Button appearance="primary" disabled={act.busy} onClick={() => void handlePause()}>
                暂停 AI 操作
              </Button>
            )}
            {active && paused && (
              <Button appearance="primary" disabled={act.busy} onClick={() => void handleResume()}>
                恢复运行
              </Button>
            )}
            {active && (
              <Button appearance="secondary" disabled={act.busy} onClick={() => void handleStop()}>
                强制关闭虚拟桌面
              </Button>
            )}
          </div>
        }
      >
        <Text size={200} className={s.hint}>
          闲思仅在隐藏桌面通过 UIA 控件模式执行操作，绝不切换你的主桌面或抢占键鼠。暂停期间由 Guard 强制拦截所有虚拟桌面工具调用，不会切走你的主桌面。
        </Text>

        {act.error && (
          <Text size={200} className={s.err} role="alert">
            操作失败：{act.error}
          </Text>
        )}
        {loadErr && (
          <MessageBar intent="error">
            <MessageBarBody>读取虚拟桌面状态失败：{loadErr}</MessageBarBody>
          </MessageBar>
        )}

        {unsupportedSurface && (
          <MessageBar intent="warning" data-testid="vd-uia-unsupported-alert">
            <MessageBarBody>
              <MessageBarTitle>自绘界面降级提示</MessageBarTitle>
              该窗口属于自绘界面，当前无法通过无输入 UIA 操作；你可以通过上方画面查看当前状态，或在主桌面直接下新指令
            </MessageBarBody>
          </MessageBar>
        )}
      </Section>

      <Section
        title="实时画面预览（只读）"
        testId="vd-preview-section"
        actions={
          <div className={s.row}>
            <Switch
              checked={autoPoll}
              onChange={(_, d) => setAutoPoll(d.checked)}
              label="自动轮询刷新"
              data-testid="vd-autopoll-switch"
            />
            <Button size="small" disabled={loading || !guardConnected} onClick={() => void refresh()}>
              手动刷新
            </Button>
          </div>
        }
      >
        {loading && !status ? (
          <Spinner label="正在读取虚拟桌面状态…" />
        ) : imgSrc ? (
          <div className={s.previewWrap}>
            <img className={s.previewImg} src={imgSrc} alt="虚拟桌面只读画面" data-testid="vd-preview-image" />
          </div>
        ) : (
          <div className={s.previewWrap} data-testid="vd-empty-state">
            <Text className={s.hint}>
              {active ? '暂无可展示的只读画面帧，可点击「手动刷新」拉取最新帧。' : '当前没有活跃的虚拟桌面会话。'}
            </Text>
          </div>
        )}
      </Section>

      <Section title="会话与 UIA 审计摘要" testId="vd-audit-section">
        <KeyValues
          items={[
            ['会话 ID', status?.session_id ? <span className={s.mono}>{status.session_id}</span> : '—'],
            [
              '目标程序',
              status?.target_app ? <UntrustedText text={status.target_app} path showWarnings={false} /> : '—',
            ],
            [
              '窗口标题',
              status?.window_title ? (
                <span data-testid="vd-window-title">
                  <UntrustedText text={status.window_title} />
                </span>
              ) : (
                '—'
              ),
            ],
            ['最新快照', status?.last_snapshot_id ? <span className={s.mono}>{status.last_snapshot_id}</span> : '—'],
            ['已抓帧数', String(status?.frame_count ?? 0)],
            [
              '最近 UIA 动作',
              lastActionText ? (
                <span data-testid="vd-last-action">
                  <UntrustedText text={lastActionText} />
                </span>
              ) : (
                '—'
              ),
            ],
            ['更新时间', status?.updated_at ? formatTime(status.updated_at) : '—'],
          ]}
        />
      </Section>
    </div>
  );
}
