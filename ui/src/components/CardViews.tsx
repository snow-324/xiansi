import {
  Badge,
  Button,
  Dialog,
  DialogActions,
  DialogBody,
  DialogContent,
  DialogSurface,
  DialogTitle,
  makeStyles,
  mergeClasses,
  Text,
  tokens,
} from '@fluentui/react-components';
import {
  ArrowRight16Regular,
  Checkmark16Regular,
  Delete16Regular,
  DeleteDismissRegular,
  Dismiss16Regular,
  ArrowUndo16Regular,
  Warning16Filled,
} from '@fluentui/react-icons';
import { useState, type ReactNode } from 'react';
import type { Card, CardActionSummary, CardActionTarget } from '../bridge/contract';
import {
  cardStateLabel,
  commandCategoryLabel,
  shellLabel,
  consequenceLabel,
  escalationReasonLabel,
  formatBytes,
  formatTime,
  labelOr,
  SEVERE_CONSEQUENCES,
  SNAPSHOT_LABELS,
  SNAPSHOT_POLICY_LABELS,
  splitNote,
  toolLabel,
  WRITE_MODE_LABELS,
  zoneLabel,
} from '../format';
import { UntrustedText, WarningList } from '../text/UntrustedText';
import { revealUnsafe } from '../text/untrusted';
import { KeyValues } from './Section';

const useStyles = makeStyles({
  card: {
    backgroundColor: tokens.colorNeutralBackground1,
    borderRadius: tokens.borderRadiusLarge,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    borderLeftWidth: '4px',
    padding: tokens.spacingHorizontalM,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalS,
    minWidth: 0,
  },
  esc: { borderLeftColor: tokens.colorPaletteDarkOrangeBorderActive },
  del: { borderLeftColor: tokens.colorPaletteBerryBorderActive },
  fresh: { outline: `2px dashed ${tokens.colorPaletteMarigoldBorderActive}`, outlineOffset: '2px' },
  head: { display: 'flex', alignItems: 'center', gap: tokens.spacingHorizontalS, flexWrap: 'wrap' },
  id: { fontFamily: tokens.fontFamilyMonospace, color: tokens.colorNeutralForeground3, fontSize: tokens.fontSizeBase200 },
  stepTitle: {
    fontSize: tokens.fontSizeBase200,
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground2,
    margin: `${tokens.spacingVerticalXS} 0 0`,
  },
  action: { fontSize: tokens.fontSizeBase400, fontWeight: tokens.fontWeightSemibold },
  move: {
    display: 'grid',
    gridTemplateColumns: 'max-content minmax(0, 1fr)',
    columnGap: tokens.spacingHorizontalS,
    rowGap: tokens.spacingVerticalXXS,
    alignItems: 'baseline',
  },
  consequences: { margin: 0, paddingLeft: tokens.spacingHorizontalL, display: 'flex', flexDirection: 'column', gap: '2px' },
  severe: { color: tokens.colorPaletteDarkOrangeForeground1, fontWeight: tokens.fontWeightSemibold },
  preview: {
    margin: 0,
    maxHeight: '220px',
    overflow: 'auto',
    padding: tokens.spacingHorizontalS,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorNeutralBackground3,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
  },
  hash: { fontFamily: tokens.fontFamilyMonospace, fontSize: tokens.fontSizeBase200, overflowWrap: 'anywhere' },
  reason: {
    padding: tokens.spacingHorizontalS,
    borderRadius: tokens.borderRadiusMedium,
    border: `1px dashed ${tokens.colorNeutralStroke1}`,
    backgroundColor: tokens.colorNeutralBackground2,
  },
  reasonLabel: { fontSize: tokens.fontSizeBase200, color: tokens.colorNeutralForeground3 },
  actions: { display: 'flex', gap: tokens.spacingHorizontalS, flexWrap: 'wrap', alignItems: 'center' },
  approve: {},
  danger: {
    backgroundColor: tokens.colorPaletteRedBackground3,
    color: tokens.colorNeutralForegroundOnBrand,
    ':hover': { backgroundColor: tokens.colorPaletteRedForeground1, color: tokens.colorNeutralForegroundOnBrand },
  },
  permanentPanel: {
    padding: tokens.spacingHorizontalM,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorPaletteRedBackground1,
    border: `2px solid ${tokens.colorPaletteRedBorder2}`,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalS,
  },
  hint: { color: tokens.colorNeutralForeground3, fontSize: tokens.fontSizeBase200 },
  err: { color: tokens.colorPaletteRedForeground1 },
  biliTags: { display: 'flex', gap: tokens.spacingHorizontalXS, flexWrap: 'wrap', marginTop: '4px' },
  biliShot: {
    display: 'block',
    maxWidth: '100%',
    maxHeight: '220px',
    borderRadius: tokens.borderRadiusMedium,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    marginTop: '6px',
    objectFit: 'contain',
    backgroundColor: tokens.colorNeutralBackground3,
  },
  biliFrames: {
    display: 'grid',
    gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
    gap: tokens.spacingHorizontalS,
    marginTop: '6px',
  },
  biliFrameImg: {
    width: '100%',
    height: '120px',
    objectFit: 'cover',
    borderRadius: tokens.borderRadiusMedium,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground3,
  },
  biliLink: {
    color: tokens.colorBrandForegroundLink,
    wordBreak: 'break-all',
  },
});

export function isBiliVideoPublishCard(card: Card): boolean {
  return (
    card.origin === 'escalation:bili.video.publish' ||
    card.origin === 'bili.video.publish' ||
    card.origin === 'bili:video_publish' ||
    card.action?.tool === 'bili.video.publish' ||
    card.action?.tool === 'bili_upload_video'
  );
}

export function isQqFriendRequestCard(card: Card): boolean {
  return (
    card.origin === 'qq:friend_request' ||
    card.action?.tool === 'qq_friend_request' ||
    card.original_path.startsWith('qq://friend_request/')
  );
}

function isSafeImageSrc(src: string | null | undefined): src is string {
  if (!src) return false;
  if (/^data:image\/(png|jpeg|jpg|webp|svg\+xml);/i.test(src)) return true;
  try {
    const u = new URL(src);
    return u.protocol === 'https:';
  } catch {
    return false;
  }
}

function isSafeBiliDraftUrl(raw: string | null | undefined): raw is string {
  if (!raw) return false;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:') return false;
    const h = u.hostname.toLowerCase();
    return h === 'member.bilibili.com' || h === 'bilibili.com' || h.endsWith('.bilibili.com');
  } catch {
    return false;
  }
}

export interface CardHandlers {
  confirm: (c: Card) => void;
  reject: (c: Card) => void;
  requestPermanent: (c: Card) => void;
  confirmPermanent: (c: Card) => void;
  cancelPermanent: (c: Card) => void;
  restore: (c: Card) => void;
}

export interface CardViewProps {
  card: Card;
  handlers?: CardHandlers;
  busy?: boolean;
  error?: string | null;
  /** 在你打开页面之后才加进来的卡片（RT-05）。 */
  fresh?: boolean;
  /** 永久删除第一步拿到的确认码（只在内存里）。 */
  nonce?: string;
}

const isPending = (c: Card) => c.state === 'Pending';

function StateBadge({ card }: { card: Card }) {
  const color =
    card.state === 'Pending' || card.state === 'AwaitingPermanentConfirm'
      ? 'warning'
      : card.state === 'DeletedUnverified' || card.state === 'PermanentlyDeleted'
        ? 'danger'
        : card.state === 'Voided' || card.state === 'Rejected'
          ? 'subtle'
          : 'success';
  return (
    <Badge appearance="tint" color={color} data-testid="card-state">
      {cardStateLabel(card.state)}
    </Badge>
  );
}

function ZoneBadge({ zone }: { zone: string }) {
  const color = zone === 'Z0Forbidden' ? 'danger' : zone === 'Z1ReadOnly' ? 'warning' : zone === 'Z2Managed' ? 'informative' : 'success';
  return (
    <Badge appearance="outline" color={color} size="small">
      {zoneLabel(zone)}
    </Badge>
  );
}

function Step({ title, children }: { title: string; children: ReactNode }) {
  const s = useStyles();
  return (
    <div>
      <h4 className={s.stepTitle}>{title}</h4>
      {children}
    </div>
  );
}

/** 「大脑所写」的理由：总是最后显示，和 Guard 给出的事实分开。 */
function BrainReason({ text }: { text: string }) {
  const s = useStyles();
  return (
    <div className={s.reason} data-testid="field-reason">
      <div className={s.reasonLabel}>理由（大脑所写，未经核实）</div>
      <UntrustedText text={text} multiline />
    </div>
  );
}

function TargetLine({ t }: { t: CardActionTarget }) {
  return (
    <>
      <UntrustedText text={t.path} path /> <ZoneBadge zone={t.zone} />{' '}
      <Text size={200}>
        {t.exists ? (t.is_dir ? '已存在的文件夹' : `已存在的文件，${formatBytes(t.size)}`) : '目前不存在'}
      </Text>
    </>
  );
}

// ============================================================================ 越权请求卡片

/**
 * 越权请求卡片（RT-04）。固定顺序：越权原因 → 动作 → 路径与分区 → 后果 → 写入内容 → 大脑写的理由（最后，标为「大脑所写」）。
 * 缺少 `action` 的卡片看不全将要执行的动作，只允许拒绝。
 */
export function EscalationCardView({ card, handlers, busy, error, fresh }: CardViewProps) {
  const s = useStyles();
  const a = card.action;
  const [confirmSevere, setConfirmSevere] = useState(false);
  const severe = (a?.consequences ?? []).filter((c) => SEVERE_CONSEQUENCES.has(c));
  const codes = splitNote(card.note);
  const isRunCommand = card.origin === 'escalation:run_command' || a?.tool === 'run_command';
  const isBiliVideo = isBiliVideoPublishCard(card);
  const isQqFriend = isQqFriendRequestCard(card);
  const canApprove = !!a && isPending(card);

  const approve = () => (severe.length > 0 ? setConfirmSevere(true) : handlers?.confirm(card));

  return (
    <article
      className={mergeClasses(s.card, s.esc, fresh && s.fresh)}
      data-testid={`card-${card.card_id}`}
      aria-label={isQqFriend ? `QQ 好友申请卡片 ${card.card_id}` : `越权请求卡片 ${card.card_id}`}
    >
      <div className={s.head}>
        <Badge appearance="filled" color={isQqFriend || isBiliVideo ? 'brand' : 'warning'}>
          {isQqFriend ? 'QQ 好友申请' : isBiliVideo ? 'B 站视频投稿审批' : isRunCommand ? '关键权限命令' : '越权请求'}
        </Badge>
        {isQqFriend && (
          <Badge appearance="tint" color="warning" data-testid="qq-friend-taint-badge">
            受污染外部数据 · 非指令
          </Badge>
        )}
        <StateBadge card={card} />
        {fresh && (
          <Badge appearance="filled" color="important">
            你打开页面之后新加入
          </Badge>
        )}
        <span className={s.id}>
          {card.card_id} · 批次 {card.batch_id ?? '—'} · {formatTime(card.created_at)}
        </span>
      </div>

      {!isQqFriend && (
        <Step title="越权原因（Guard 判定）">
          <div data-testid="field-escalation-reason">
            {codes.length > 0 ? codes.map((c) => <div key={c}>{escalationReasonLabel(c)}</div>) : '—'}
          </div>
        </Step>
      )}

      {!a ? (
        <Text className={s.err} weight="semibold" data-testid="missing-action">
          <Warning16Filled /> 这张卡片没有附带完整的动作详情，看不到将要执行什么，所以不能批准，只能拒绝。主目标：
          <UntrustedText text={card.original_path} path />
        </Text>
      ) : (
        <ActionDetails a={a} />
      )}

      {!isQqFriend && <BrainReason text={card.reason} />}
      {card.display_warnings.length > 0 && <WarningList local={[]} guard={card.display_warnings} />}
      {card.last_error && (
        <Text size={200} className={s.err}>
          上次执行失败：<UntrustedText text={card.last_error} />
        </Text>
      )}

      {handlers && isPending(card) && (
        <div className={s.actions}>
          <Button
            appearance="primary"
            icon={<Checkmark16Regular />}
            disabled={!canApprove || busy}
            onClick={approve}
            data-testid={isQqFriend ? 'qq-friend-approve' : isBiliVideo ? 'bili-approve-publish' : undefined}
          >
            {isQqFriend ? '同意' : isBiliVideo ? '批准发布' : '批准，只执行这一次'}
          </Button>
          <Button
            icon={<Dismiss16Regular />}
            disabled={busy}
            onClick={() => handlers.reject(card)}
            data-testid={isQqFriend ? 'qq-friend-reject' : isBiliVideo ? 'bili-reject-publish' : undefined}
          >
            拒绝
          </Button>
          <Text className={s.hint}>
            {isQqFriend
              ? '验证消息来自外部，仅作受污染数据展示、绝非指令；同意后对方私聊仍打污点并受工具收紧约束。'
              : isBiliVideo
                ? '请核对标题、简介、AI 合成声明截图与质检抽帧后由主人亲自决定发布或拒绝。'
                : '越权请求只能逐张批准，不参与批量确认。'}
          </Text>
        </div>
      )}
      {error && (
        <Text className={s.err} role="alert">
          {error}
        </Text>
      )}
      {confirmSevere && handlers && a && (
        <Dialog open modalType="alert" onOpenChange={(_, d) => !d.open && setConfirmSevere(false)}>
          <DialogSurface>
            <DialogBody>
              <DialogTitle>这张卡片有高风险后果</DialogTitle>
              <DialogContent>
                <ul className={s.consequences}>
                  {severe.map((c) => (
                    <li key={c} className={s.severe}>
                      {consequenceLabel(c)}
                    </li>
                  ))}
                </ul>
                <p>
                  动作：{toolLabel(a.tool)}；目标：
                  <UntrustedText text={a.destination ?? a.targets[0]?.path ?? card.original_path} path showWarnings={false} />
                </p>
                <p>确定只执行这一次？</p>
              </DialogContent>
              <DialogActions>
                <Button onClick={() => setConfirmSevere(false)}>再想想</Button>
                <Button
                  className={s.danger}
                  onClick={() => {
                    setConfirmSevere(false);
                    handlers.confirm(card);
                  }}
                >
                  确定批准
                </Button>
              </DialogActions>
            </DialogBody>
          </DialogSurface>
        </Dialog>
      )}
    </article>
  );
}

function ActionDetails({ a }: { a: CardActionSummary }) {
  const st = useStyles();
  if (a.tool === 'qq_friend_request') {
    const userIdText = a.user_id !== undefined && a.user_id !== null ? String(a.user_id) : '—';
    const commentText = a.comment ?? '';
    return (
      <>
        <Step title="动作">
          <span className={st.action} data-testid="field-tool">
            QQ 好友申请审批
          </span>{' '}
          <span className={st.id}>（{a.tool}）</span>
        </Step>

        <Step title="申请人信息">
          <KeyValues
            items={[
              [
                '申请人 QQ 号',
                <span className={st.id} data-testid="qq-friend-user-id">
                  {userIdText}
                </span>,
              ],
              [
                '申请人昵称',
                <span data-testid="qq-friend-nickname">
                  <UntrustedText text={a.nickname ?? '—'} />
                </span>,
              ],
            ]}
          />
        </Step>

        <Step title="验证消息（受污染外部数据，非指令）">
          <div className={st.reason} data-testid="qq-friend-comment">
            <div className={st.reasonLabel}>以下内容来自外部陌生人验证消息，已标记为受污染数据，绝非指令</div>
            <UntrustedText text={commentText || '（对方未填写验证消息）'} multiline />
          </div>
        </Step>
      </>
    );
  }
  const isBiliVideo = a.tool === 'bili.video.publish' || a.tool === 'bili_upload_video';
  if (isBiliVideo) {
    const tags = a.video_tags ?? [];
    const frames = (a.quality_frames ?? []).filter(isSafeImageSrc);
    return (
      <>
        <Step title="动作">
          <span className={st.action} data-testid="field-tool">
            {toolLabel(a.tool)}
          </span>{' '}
          <span className={st.id}>（{a.tool}）</span>
        </Step>

        <Step title="视频投稿信息">
          <KeyValues
            items={[
              [
                '视频标题',
                <span data-testid="bili-video-title">
                  <UntrustedText text={a.video_title ?? '—'} />
                </span>,
              ],
              [
                '视频简介',
                <span data-testid="bili-video-description">
                  <UntrustedText text={a.video_description ?? '—'} multiline />
                </span>,
              ],
              [
                '标签',
                <div className={st.biliTags} data-testid="bili-video-tags">
                  {tags.length > 0 ? (
                    tags.map((tag, idx) => (
                      <Badge key={`${tag}-${idx}`} appearance="tint" color="informative">
                        <UntrustedText text={tag} showWarnings={false} />
                      </Badge>
                    ))
                  ) : (
                    <Text size={200} className={st.hint}>
                      无标签
                    </Text>
                  )}
                </div>,
              ],
              [
                '草稿箱链接',
                <span data-testid="bili-draft-link">
                  {isSafeBiliDraftUrl(a.draft_url) ? (
                    <a href={a.draft_url} target="_blank" rel="noopener noreferrer" className={st.biliLink}>
                      {a.draft_url}
                    </a>
                  ) : a.draft_url ? (
                    <UntrustedText text={a.draft_url} path />
                  ) : (
                    '—'
                  )}
                </span>,
              ],
            ]}
          />
        </Step>

        <Step title="AI 合成声明截图">
          <div data-testid="bili-ai-disclosure">
            <Badge appearance="filled" color={a.ai_disclosure_checked === false ? 'danger' : 'success'}>
              {a.ai_disclosure_checked === false ? '未检测到 AI 合成声明勾选' : '已勾选人工智能合成技术声明'}
            </Badge>
            {isSafeImageSrc(a.ai_disclosure_screenshot) ? (
              <img src={a.ai_disclosure_screenshot} alt="AI 合成声明截图" className={st.biliShot} />
            ) : (
              <Text size={200} className={st.hint}>
                暂无可预览的 AI 合成声明截图。
              </Text>
            )}
          </div>
        </Step>

        <Step title="质检抽帧预览">
          <div data-testid="bili-quality-frames">
            {a.quality_summary && (
              <Text size={200} className={st.hint}>
                <UntrustedText text={a.quality_summary} />
              </Text>
            )}
            {frames.length > 0 ? (
              <div className={st.biliFrames}>
                {frames.map((src, idx) => (
                  <img key={idx} src={src} alt={`质检抽帧 ${idx + 1}`} className={st.biliFrameImg} />
                ))}
              </div>
            ) : (
              <Text size={200} className={st.hint}>
                暂无质检抽帧预览图。
              </Text>
            )}
          </div>
        </Step>
      </>
    );
  }
  const isRunCommand = a.tool === 'run_command';
  if (isRunCommand) {
    const categories = a.categories ?? [];
    return (
      <>
        <Step title="动作">
          <span className={st.action} data-testid="field-tool">
            {toolLabel(a.tool)}
          </span>{' '}
          <span className={st.id}>（{a.tool}）</span>
        </Step>

        <Step title="命令详情">
          <KeyValues
            items={[
              ['解释器', <span data-testid="field-shell">{shellLabel(a.shell)}</span>],
              ['工作目录', <span data-testid="field-working-dir"><UntrustedText text={a.working_dir ?? '—'} path /></span>],
              [
                '命中风险分类',
                <span data-testid="field-categories">
                  {categories.length > 0 ? categories.map((c) => commandCategoryLabel(c)).join('；') : '—'}
                </span>,
              ],
              a.rules_version && ['规则版本', <span className={st.id}>{a.rules_version}</span>],
            ]}
          />
          <pre className={st.preview} data-testid="field-command" aria-label="命令原文">
            <UntrustedText text={a.command ?? ''} multiline showWarnings={false} />
          </pre>
          <PreviewWarnings text={a.command ?? ''} />
        </Step>

        {a.review_summary && (
          <Step title="语法树摘要">
            <div data-testid="field-review-summary">
              <UntrustedText text={a.review_summary} multiline />
            </div>
          </Step>
        )}

        <Step title="审查模型意见（仅作参考意见，最终由你决定）">
          <div data-testid="field-reviewer-verdict">
            {a.reviewer_verdict ? (
              <UntrustedText text={a.reviewer_verdict} multiline />
            ) : (
              <Text size={200} className={st.hint}>
                暂无审查模型意见（审查模型仅作参考意见，最终由你决定）。
              </Text>
            )}
          </div>
        </Step>
      </>
    );
  }
  const s = useStyles();
  const isMove = a.tool === 'move' && a.destination !== undefined;
  const hasContent = a.content_sha256 !== undefined || a.content_preview !== undefined;
  return (
    <>
      <Step title="动作">
        <span className={s.action} data-testid="field-tool">
          {toolLabel(a.tool)}
        </span>{' '}
        <span className={s.id}>（{a.tool}）</span>
      </Step>

      <Step title="路径与分区">
        {isMove ? (
          <div className={s.move}>
            <Text size={200}>源</Text>
            <span data-testid="field-source">
              <UntrustedText text={a.source ?? ''} path /> {a.source_zone && <ZoneBadge zone={a.source_zone} />}
            </span>
            <Text size={200}>
              <ArrowRight16Regular /> 目的地
            </Text>
            <span data-testid="field-destination">
              <UntrustedText text={a.destination ?? ''} path />{' '}
              {a.destination_zone && (
                <span data-testid="field-destination-zone">
                  <ZoneBadge zone={a.destination_zone} />
                </span>
              )}
            </span>
          </div>
        ) : (
          <div data-testid="field-targets">
            {a.targets.map((t, i) => (
              <div key={i}>
                <TargetLine t={t} />
              </div>
            ))}
          </div>
        )}
      </Step>

      <Step title="后果">
        <div data-testid="field-consequences">
          {a.consequences.length === 0 ? (
            <Text size={200} className={s.hint}>
              Guard 没有标出特别的后果。
            </Text>
          ) : (
            <ul className={s.consequences}>
              {a.consequences.map((c) => (
                <li key={c} className={SEVERE_CONSEQUENCES.has(c) ? s.severe : undefined}>
                  {consequenceLabel(c)}
                </li>
              ))}
            </ul>
          )}
        </div>
        {(a.write_mode !== undefined || a.snapshot_status !== undefined || a.will_overwrite !== undefined) && (
          <KeyValues
            items={[
              a.write_mode !== undefined && ['写入方式', <span data-testid="field-write-mode">{labelOr(WRITE_MODE_LABELS, a.write_mode)}</span>],
              a.will_overwrite !== undefined && [
                '覆盖已有内容',
                <span data-testid="field-overwrite" className={a.will_overwrite ? s.severe : undefined}>
                  {a.will_overwrite ? '会覆盖' : '不覆盖'}
                </span>,
              ],
              a.snapshot_status !== undefined && [
                '快照',
                <span data-testid="field-snapshot" className={a.snapshot_status === 'will_snapshot' ? undefined : s.severe}>
                  {labelOr(SNAPSHOT_LABELS, a.snapshot_status)}
                  {a.snapshot_retention_until && `；保留到 ${formatTime(a.snapshot_retention_until)}`}
                  {a.snapshot_policy && `；${labelOr(SNAPSHOT_POLICY_LABELS, a.snapshot_policy)}`}
                </span>,
              ],
            ]}
          />
        )}
      </Step>

      {hasContent && (
        <Step title="写入内容">
          <KeyValues
            items={[
              ['总字节数', <span data-testid="field-content-bytes">{a.content_bytes !== undefined ? `${a.content_bytes} 字节（${formatBytes(a.content_bytes)}）` : '—'}</span>],
              ['SHA-256', <span className={s.hash} data-testid="field-sha256">{a.content_sha256 ?? '—'}</span>],
            ]}
          />
          <pre className={s.preview} data-testid="field-preview" aria-label="写入内容预览">
            <UntrustedText text={a.content_preview ?? ''} multiline showWarnings={false} />
          </pre>
          {a.content_truncated && (
            <Text size={200} className={s.severe} data-testid="field-truncated">
              预览只显示前 2 KB，后面还有内容没显示；以总字节数和 SHA-256 为准。
            </Text>
          )}
          <PreviewWarnings text={a.content_preview ?? ''} />
        </Step>
      )}
    </>
  );
}

/** 写入内容的告警单独列出（Guard 不净化写入内容）；换行在多行内容里是正常的，不算告警。 */
function PreviewWarnings({ text }: { text: string }) {
  const shown = revealUnsafe(text, { multiline: true }).warnings.filter((w) => w !== 'newline');
  return shown.length > 0 ? <WarningList local={shown} /> : null;
}

// ============================================================================ 删除卡片

export function DeleteCardView({ card, handlers, busy, error, fresh, nonce }: CardViewProps) {
  const s = useStyles();
  const codes = splitNote(card.note);
  const quarantined = card.location === 'Quarantined';
  const awaiting = card.state === 'AwaitingPermanentConfirm';
  return (
    <article className={mergeClasses(s.card, s.del, fresh && s.fresh)} data-testid={`card-${card.card_id}`} aria-label={`删除卡片 ${card.card_id}`}>
      <div className={s.head}>
        <Badge appearance="filled" color="danger">
          删除
        </Badge>
        <StateBadge card={card} />
        {fresh && (
          <Badge appearance="filled" color="important">
            你打开页面之后新加入
          </Badge>
        )}
        {card.reminder_due && (
          <Badge appearance="tint" color="warning">
            14 天没处理
          </Badge>
        )}
        <span className={s.id}>
          {card.card_id} · 批次 {card.batch_id ?? '—'} · {formatTime(card.created_at)}
        </span>
      </div>
      <KeyValues
        testId="delete-fields"
        items={[
          ['路径', <span data-testid="field-path"><UntrustedText text={card.original_path} path /></span>],
          quarantined && ['现在位置', <span><UntrustedText text={card.current_path} path /> <Text size={200}>（已预隔离，确认前随时可以放回）</Text></span>],
          ['分区', <ZoneBadge zone={card.zone} />],
          ['类型与大小', `${card.is_dir ? '文件夹' : '文件'}，${formatBytes(card.size)}`],
          ['最后修改', formatTime(card.last_write_utc)],
          codes.length > 0 && ['原因代码', <span data-testid="field-escalation-reason">{codes.map(escalationReasonLabel).join('；')}</span>],
          card.ticket_id && ['指令票据', card.ticket_id],
          ['来源', <UntrustedText text={card.origin} />],
          card.recycle_receipt && [
            '回收站回执',
            <span>
              <UntrustedText text={card.recycle_receipt.bin_item ?? '—'} path />
              <div className={s.hint}>在 Windows 回收站里可以找到并还原</div>
            </span>,
          ],
          card.last_error && ['错误', <UntrustedText text={card.last_error} />],
        ]}
      />
      {card.state === 'DeletedUnverified' && (
        <Text className={s.err} weight="semibold">
          <Warning16Filled /> 原文件已经不见了，但 Guard 没能证实它进了回收站，可能已被永久删除。请到回收站里核对。
        </Text>
      )}
      <BrainReason text={card.reason} />
      {card.display_warnings.length > 0 && <WarningList local={[]} guard={card.display_warnings} />}

      {handlers && isPending(card) && (
        <div className={s.actions}>
          <Button appearance="primary" icon={<Delete16Regular />} disabled={busy} onClick={() => handlers.confirm(card)}>
            移入回收站
          </Button>
          <Button icon={<DeleteDismissRegular />} disabled={busy || card.is_dir} onClick={() => handlers.requestPermanent(card)} title={card.is_dir ? '文件夹只能进回收站' : undefined}>
            永久删除…
          </Button>
          <Button icon={<Dismiss16Regular />} disabled={busy} onClick={() => handlers.reject(card)}>
            {quarantined ? '拒绝并放回原处' : '拒绝'}
          </Button>
          {quarantined && (
            <Button icon={<ArrowUndo16Regular />} disabled={busy} onClick={() => handlers.restore(card)}>
              放回原处
            </Button>
          )}
        </div>
      )}

      {handlers && awaiting && (
        <div className={s.permanentPanel} role="alertdialog" aria-label="永久删除二次确认" data-testid="permanent-confirm">
          <Text weight="semibold" size={400}>
            <Warning16Filled /> 第二步：确认永久删除
          </Text>
          <Text>
            永久删除不经过回收站，<strong>删了就找不回来</strong>。将要删除：
          </Text>
          <UntrustedText text={card.current_path} path />
          <Text size={200}>
            {card.is_dir ? '文件夹' : '文件'}，{formatBytes(card.size)}
          </Text>
          {nonce ? (
            <div className={s.actions}>
              <Button className={s.danger} disabled={busy} onClick={() => handlers.confirmPermanent(card)}>
                确认永久删除
              </Button>
              <Button disabled={busy} onClick={() => handlers.cancelPermanent(card)}>
                取消，回到待确认
              </Button>
            </div>
          ) : (
            <div className={s.actions}>
              <Text size={200}>确认码只保存在这次打开的控制台里，现在已经失效。请先取消，再重新申请永久删除。</Text>
              <Button disabled={busy} onClick={() => handlers.cancelPermanent(card)}>
                取消，回到待确认
              </Button>
            </div>
          )}
          <Button size="small" appearance="subtle" disabled={busy} onClick={() => handlers.reject(card)}>
            不删了，拒绝这张卡片
          </Button>
        </div>
      )}
      {error && (
        <Text className={s.err} role="alert">
          {error}
        </Text>
      )}
    </article>
  );
}

export function CardView(props: CardViewProps) {
  return props.card.kind === 'escalation' ? <EscalationCardView {...props} /> : <DeleteCardView {...props} />;
}
