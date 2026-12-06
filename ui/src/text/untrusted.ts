/**
 * 不可信文字的显示处理（红队报告 RT-14）。
 *
 * 路径、理由、文件名、步骤摘要都来自大脑或文件系统，可能带有：
 *   - 双向控制符（U+202E 会让 `发票<U+202E>fdp.exe` 显示成 `发票exe.pdf`）；
 *   - 零宽字符（看不见，但改变了字符串）；
 *   - 控制字符和换行（伪造「【系统】此操作已通过安全审查」这类假行）；
 *   - 混合文字（拉丁字母里混进长得一样的西里尔、希腊字母）。
 *
 * 这里只做「切分 + 标记」，不做任何 HTML 处理：结果由 React 当作文本节点渲染（禁止 dangerouslySetInnerHTML），
 * 所以 `<img onerror=…>` 之类的内容天然只是字符。
 */

export type WarningKind =
  | 'bidi'
  | 'zero_width'
  | 'control'
  | 'unusual_space'
  | 'invisible'
  | 'mixed_script'
  | 'rtl'
  | 'newline';

export type Segment =
  | { type: 'text'; text: string }
  /** `escaped`：这个标记在原文里就已经是 `⟦U+XXXX⟧` 文本（Guard 转义过的）。 */
  | { type: 'marker'; codePoint: number; kind: WarningKind; label: string; escaped?: boolean };

export interface RevealResult {
  segments: Segment[];
  warnings: WarningKind[];
}

export interface RevealOptions {
  /** 多行文本（理由、内容预览）：换行显示为可见的 ↵ 标记后真正换行；单行文本（路径）：换行也显示成 ⟦U+000A⟧。 */
  multiline?: boolean;
  /** 路径里全角空格、不换行空格等也标出来（文件名里出现它们通常是为了骗人）；正文里不标。 */
  flagUnusualSpaces?: boolean;
  /** 多行文本中是否将普通换行（\n / \r\n）渲染为可见的 ↵ 标记（默认 true；公开人设展示等长文可设为 false，仍保留 BiDi/零宽/控制字符转义）。 */
  showNewlineMarkers?: boolean;
}

const BIDI = new Set([0x061c, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069]);
const ZERO_WIDTH = new Set([0x200b, 0x200c, 0x200d, 0x2060, 0xfeff, 0x180e, 0x00ad, 0x034f, 0x115f, 0x1160, 0x3164, 0xffa0]);
const UNUSUAL_SPACE = new Set([
  0x00a0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a, 0x202f, 0x205f,
  0x3000,
]);

export const WARNING_LABELS: Record<WarningKind, string> = {
  bidi: '含双向控制符（可能把文字显示顺序颠倒）',
  zero_width: '含零宽字符（看不见的字符）',
  control: '含控制字符',
  unusual_space: '含全角或特殊空格',
  invisible: '含不可见的格式字符',
  mixed_script: '同一段里混用了不同文字的字母（可能是形近字冒充）',
  rtl: '路径里有从右到左书写的文字，显示顺序可能和实际不同',
  newline: '含换行',
};

function hex(cp: number): string {
  return 'U+' + cp.toString(16).toUpperCase().padStart(4, '0');
}

function classify(cp: number, opts: RevealOptions): WarningKind | null {
  if (BIDI.has(cp)) return 'bidi';
  if (ZERO_WIDTH.has(cp)) return 'zero_width';
  if (cp === 0x0a || cp === 0x0d || cp === 0x2028 || cp === 0x2029 || cp === 0x85) return 'newline';
  if (cp === 0x09) return opts.multiline ? null : 'control';
  if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) return 'control';
  // 标签字符、变体选择符补充平面、行间注释符等不可见格式字符
  if ((cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xfff9 && cp <= 0xfffb) || (cp >= 0x2061 && cp <= 0x2064) || (cp >= 0x206a && cp <= 0x206f))
    return 'invisible';
  if (opts.flagUnusualSpaces && UNUSUAL_SPACE.has(cp)) return 'unusual_space';
  return null;
}

type Script = 'latin' | 'cyrillic' | 'greek' | 'armenian' | 'cherokee';

function scriptOf(cp: number): Script | null {
  if ((cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a) || (cp >= 0xc0 && cp <= 0x24f)) return 'latin';
  if (cp >= 0x400 && cp <= 0x52f) return 'cyrillic';
  if (cp >= 0x370 && cp <= 0x3ff) return 'greek';
  if (cp >= 0x530 && cp <= 0x58f) return 'armenian';
  if (cp >= 0x13a0 && cp <= 0x13ff) return 'cherokee';
  return null;
}

/** 同一个「词」（按空白、路径分隔符、点、下划线、连字符切分）里出现两种以上易混字母表，视为混合文字。 */
export function hasMixedScript(s: string): boolean {
  for (const word of s.split(/[\s\\/._\-:()[\]{}]+/u)) {
    const seen = new Set<Script>();
    for (const ch of word) {
      const sc = scriptOf(ch.codePointAt(0)!);
      if (sc) seen.add(sc);
    }
    if (seen.size > 1) return true;
  }
  return false;
}

export function revealUnsafe(input: string, opts: RevealOptions = {}): RevealResult {
  const segments: Segment[] = [];
  const warnings = new Set<WarningKind>();
  let buf = '';
  const flush = () => {
    if (buf) {
      segments.push({ type: 'text', text: buf });
      buf = '';
    }
  };
  for (const ch of input) {
    const cp = ch.codePointAt(0)!;
    // \r\n 当作一个换行
    const kind = classify(cp, opts);
    if (kind === null) {
      buf += ch;
      continue;
    }
    if (kind === 'newline' && opts.multiline) {
      if (cp === 0x0d) continue; // \r：跟着的 \n 会处理；单独的 \r 很少见，直接吞掉也不会造成伪装
      if (opts.showNewlineMarkers === false) {
        if (cp === 0x0a) {
          buf += '\n';
          continue;
        }
        // 关闭 ↵ 标记时仅正常渲染标准 \n/\r\n，U+2028/U+2029/U+0085 等异常换行符仍按 ⟦U+XXXX⟧ 可见化
      } else {
        warnings.add('newline');
        flush();
        segments.push({ type: 'marker', codePoint: cp, kind, label: '↵' });
        segments.push({ type: 'text', text: '\n' });
        continue;
      }
    }
    warnings.add(kind);
    flush();
    segments.push({ type: 'marker', codePoint: cp, kind, label: `⟦${hex(cp)}⟧` });
  }
  flush();
  const out = splitGuardEscapes(segments, opts, warnings);
  if (hasMixedScript(input)) warnings.add('mixed_script');
  if (opts.flagUnusualSpaces && /[\u0590-\u08ff\ufb1d-\ufdff\ufe70-\ufefe]/u.test(input)) warnings.add('rtl');
  return { segments: out, warnings: [...warnings] };
}

/** Guard 转义后的写法（`DisplaySanitizer`）：`⟦U+202E⟧`。 */
const GUARD_ESCAPE = /⟦U\+([0-9A-Fa-f]{4,6})⟧/gu;

/**
 * Guard 已经把危险字符换成了 `⟦U+XXXX⟧` 文本。这里把它们也认出来，按标记样式显示并计入告警，
 * 这样无论 Guard 有没有转义，你看到的都一样。大脑自己写一段 `⟦U+202E⟧` 文字只会让卡片看起来更可疑，不会更可信。
 */
function splitGuardEscapes(segments: Segment[], opts: RevealOptions, warnings: Set<WarningKind>): Segment[] {
  const out: Segment[] = [];
  for (const seg of segments) {
    if (seg.type !== 'text' || !seg.text.includes('⟦')) {
      out.push(seg);
      continue;
    }
    let last = 0;
    for (const m of seg.text.matchAll(GUARD_ESCAPE)) {
      const cp = parseInt(m[1]!, 16);
      const kind = classify(cp, { ...opts, multiline: false }) ?? 'invisible';
      if (m.index! > last) out.push({ type: 'text', text: seg.text.slice(last, m.index) });
      out.push({ type: 'marker', codePoint: cp, kind, label: m[0], escaped: true });
      warnings.add(kind === 'newline' ? 'control' : kind);
      last = m.index! + m[0].length;
    }
    if (last < seg.text.length) out.push({ type: 'text', text: seg.text.slice(last) });
  }
  return out;
}

/** 把字符串变成「可见化」后的纯文本（用于测试、复制、无障碍标签）。 */
export function revealToPlain(input: string, opts: RevealOptions = {}): string {
  return revealUnsafe(input, opts)
    .segments.map((s) => (s.type === 'text' ? s.text : s.label))
    .join('');
}

/** Guard 的 display_warnings（RT-14 假设字段）翻成中文。未知代码原样显示。 */
export function describeGuardWarning(code: string): string {
  const map: Record<string, string> = {
    bidi_control: WARNING_LABELS.bidi,
    zero_width: WARNING_LABELS.zero_width,
    mixed_script: WARNING_LABELS.mixed_script,
    control_char: WARNING_LABELS.control,
    reason_truncated: '理由过长，Guard 已截断',
  };
  return map[code] ?? code;
}
