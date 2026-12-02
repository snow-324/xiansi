import { makeStyles, tokens } from '@fluentui/react-components';
import { ERROR_LABELS, type RawError } from '../bridge/client';
import { UntrustedText } from '../text/UntrustedText';

const useStyles = makeStyles({
  err: { color: tokens.colorPaletteRedForeground1, display: 'block' },
  code: { fontFamily: tokens.fontFamilyMonospace },
  hint: { color: tokens.colorNeutralForeground3, display: 'block' },
});

/**
 * 后端（Shell / Guard / Core）拒绝时，把错误**原样**显示出来：错误代码 + 后端给的说明，不翻译、不改写。
 * 说明可能带有任意字符，按不可信文字显示（纯文本 + 危险字符标记），从不解释 HTML。
 */
export function BackendError({ error, prefix = '保存失败' }: { error: RawError | null; prefix?: string }) {
  const s = useStyles();
  if (!error) return null;
  const showMessage = error.message.length > 0 && error.message !== error.code;
  // 后端没给说明时，补一句常见代码的中文说明（给了说明就只显示原文）
  const label = !showMessage && error.code && Object.hasOwn(ERROR_LABELS, error.code) ? ERROR_LABELS[error.code] : undefined;
  return (
    <span className={s.err} role="alert" data-testid="backend-error">
      {prefix}
      {error.code && (
        <>
          （<span className={s.code} data-testid="backend-error-code">{error.code}</span>）
        </>
      )}
      {showMessage && (
        <>
          ：<UntrustedText text={error.message} data-testid="backend-error-message" />
        </>
      )}
      {label && (
        <span className={s.hint} data-testid="backend-error-hint">
          {label}
        </span>
      )}
    </span>
  );
}
