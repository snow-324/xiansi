import { makeStyles, tokens, Tooltip } from '@fluentui/react-components';
import { Warning16Regular } from '@fluentui/react-icons';
import { describeGuardWarning, revealUnsafe, WARNING_LABELS, type WarningKind } from './untrusted';

const useStyles = makeStyles({
  text: {
    // 不可信文字：保留空白但允许在任意位置折行（长路径），不做任何 HTML 解释
    whiteSpace: 'pre-wrap',
    overflowWrap: 'anywhere',
    wordBreak: 'break-all',
  },
  mono: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase200,
  },
  marker: {
    display: 'inline-block',
    padding: `0 ${tokens.spacingHorizontalXXS}`,
    margin: `0 1px`,
    borderRadius: tokens.borderRadiusSmall,
    backgroundColor: tokens.colorPaletteMarigoldBackground2,
    color: tokens.colorPaletteMarigoldForeground2,
    outline: `1px solid ${tokens.colorPaletteMarigoldBorderActive}`,
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: tokens.fontSizeBase100,
    fontWeight: tokens.fontWeightSemibold,
    // 标记本身不能被双向算法搬动位置
    unicodeBidi: 'isolate',
    direction: 'ltr',
    whiteSpace: 'nowrap',
  },
  warnings: {
    display: 'flex',
    flexWrap: 'wrap',
    gap: tokens.spacingHorizontalXS,
    marginTop: tokens.spacingVerticalXXS,
  },
  warning: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: tokens.spacingHorizontalXXS,
    padding: `0 ${tokens.spacingHorizontalXS}`,
    borderRadius: tokens.borderRadiusMedium,
    backgroundColor: tokens.colorPaletteMarigoldBackground1,
    color: tokens.colorPaletteMarigoldForeground2,
    fontSize: tokens.fontSizeBase200,
  },
});

export interface UntrustedTextProps {
  text: string;
  /** 多行（理由、写入内容）：默认换行显示为 ↵ 后真正换行。单行（路径、文件名）默认将换行转义为 ⟦U+000A⟧。 */
  multiline?: boolean;
  /** 多行模式下是否展示黄色 ↵ 换行标记（默认 true；长文阅读区可设为 false）。 */
  showNewlineMarkers?: boolean;
  /** 路径：等宽字体，并且把全角空格、不换行空格也标出来。 */
  path?: boolean;
  /** 在文字下面列出告警（默认 true）。 */
  showWarnings?: boolean;
  /** 额外的告警（Guard 的 `display_warnings`）。 */
  guardWarnings?: readonly string[];
  className?: string;
  'data-testid'?: string;
}

/**
 * 显示一段不可信文字（RT-14）。只生成文本节点和标记 `<span>`，从不解释 HTML；
 * 双向控制符、零宽字符、控制字符显示成 `⟦U+XXXX⟧` 标记，整段用 `<bdi>` 隔离，防止它影响周围的文字方向。
 */
export function UntrustedText(props: UntrustedTextProps) {
  const s = useStyles();
  const { segments, warnings } = revealUnsafe(props.text, {
    multiline: props.multiline,
    flagUnusualSpaces: props.path,
    showNewlineMarkers: props.showNewlineMarkers,
  });
  const guard = (props.guardWarnings ?? []).filter((w) => !warnings.some((k) => GUARD_TO_LOCAL[w] === k));
  const showWarnings = props.showWarnings !== false && (warnings.length > 0 || guard.length > 0);
  return (
    <>
      <bdi
        dir="ltr"
        className={[s.text, props.path ? s.mono : '', props.className ?? ''].join(' ')}
        data-testid={props['data-testid']}
        data-untrusted="true"
      >
        {segments.map((seg, i) =>
          seg.type === 'text' ? (
            seg.text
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
      {showWarnings && <WarningList local={warnings} guard={guard} />}
    </>
  );
}

const GUARD_TO_LOCAL: Record<string, WarningKind> = {
  bidi_control: 'bidi',
  zero_width: 'zero_width',
  control_char: 'control',
  mixed_script: 'mixed_script',
};

export function WarningList({ local, guard }: { local: readonly WarningKind[]; guard?: readonly string[] }) {
  const s = useStyles();
  const items = [...local.map((k) => WARNING_LABELS[k]), ...(guard ?? []).map(describeGuardWarning)];
  if (items.length === 0) return null;
  return (
    <span className={s.warnings} role="note" aria-label="文字告警">
      {[...new Set(items)].map((t) => (
        <Tooltip key={t} content="这段文字来自大脑或文件系统，可能被用来伪装。标记处是原文里看不见或会改变显示顺序的字符。" relationship="description">
          <span className={s.warning} data-testid="text-warning">
            <Warning16Regular />
            {t}
          </span>
        </Tooltip>
      ))}
    </span>
  );
}
