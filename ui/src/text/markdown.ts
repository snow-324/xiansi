export type TableAlign = 'left' | 'center' | 'right' | null;

export type MarkdownInline =
  | { type: 'text'; text: string }
  | { type: 'code'; text: string }
  | { type: 'strong'; children: MarkdownInline[] }
  | { type: 'em'; children: MarkdownInline[] }
  | { type: 'del'; children: MarkdownInline[] }
  | { type: 'link'; label: MarkdownInline[]; url: string }
  | { type: 'blocked_link'; label: MarkdownInline[]; reason: string }
  | { type: 'image'; alt: string; blocked: boolean };

export interface MarkdownListItem {
  checked: boolean | null;
  blocks: MarkdownBlock[];
}

export type MarkdownBlock =
  | { type: 'heading'; level: 1 | 2 | 3 | 4 | 5 | 6; inlines: MarkdownInline[] }
  | { type: 'paragraph'; lines: MarkdownInline[][] }
  | { type: 'code_block'; language: string | null; code: string }
  | { type: 'blockquote'; blocks: MarkdownBlock[] }
  | { type: 'list'; ordered: boolean; start: number; items: MarkdownListItem[] }
  | { type: 'hr' }
  | { type: 'table'; alignments: TableAlign[]; headers: MarkdownInline[][]; rows: MarkdownInline[][][] };

const MAX_INLINE_DEPTH = 8;
const MAX_BLOCK_DEPTH = 8;
const ASCII_PUNCT = new Set('!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~'.split(''));
const UNSAFE_URL_CHARS = /[\u0000-\u0020\u007F\u00AD\u034F\u061C\u115F\u1160\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0<>]/u;

/**
 * 严格校验 Markdown 链接 URL：仅允许无控制符/BiDi/内嵌凭据的 `http://` 与 `https://`，
 * 一律拒绝 `javascript:`、`data:`、`vbscript:`、`file:`、`blob:`、协议相对 `//` 及混淆变体。
 */
export function sanitizeSafeUrl(raw: string): string | null {
  if (typeof raw !== 'string') return null;
  let candidate = raw.trim();
  if (!candidate) return null;

  if (candidate.startsWith('<') && candidate.endsWith('>') && candidate.length >= 2) {
    candidate = candidate.slice(1, -1).trim();
  }

  // 支持 `[text](https://example.com "可选标题")`
  const withTitle = /^(\S+)\s+(?:"[^"]*"|'[^']*'|\([^)]*\))$/.exec(candidate);
  if (withTitle) {
    candidate = withTitle[1]!;
  }

  if (!candidate || UNSAFE_URL_CHARS.test(candidate)) {
    return null;
  }

  if (!/^https?:\/\/[^/\s]/i.test(candidate)) {
    return null;
  }

  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (!parsed.hostname || parsed.username || parsed.password) {
      return null;
    }
    return parsed.href;
  } catch {
    return null;
  }
}

function pushText(out: MarkdownInline[], text: string): void {
  if (!text) return;
  const last = out[out.length - 1];
  if (last && last.type === 'text') {
    last.text += text;
  } else {
    out.push({ type: 'text', text });
  }
}

function skipBacktickSpan(src: string, start: number): number {
  let ticks = 0;
  while (start + ticks < src.length && src[start + ticks] === '`') ticks++;
  let pos = start + ticks;
  while (pos < src.length) {
    if (src[pos] === '`') {
      let run = 0;
      while (pos + run < src.length && src[pos + run] === '`') run++;
      if (run === ticks) return pos + run;
      pos += run;
    } else {
      pos++;
    }
  }
  return start + ticks;
}

function findClosingBracket(src: string, openIdx: number): number {
  let depth = 1;
  let pos = openIdx + 1;
  while (pos < src.length) {
    const ch = src[pos]!;
    if (ch === '\\' && pos + 1 < src.length) {
      pos += 2;
      continue;
    }
    if (ch === '`') {
      pos = skipBacktickSpan(src, pos);
      continue;
    }
    if (ch === '[') depth++;
    else if (ch === ']') {
      depth--;
      if (depth === 0) return pos;
    }
    pos++;
  }
  return -1;
}

function findClosingParen(src: string, openIdx: number): number {
  let depth = 1;
  let pos = openIdx + 1;
  while (pos < src.length) {
    const ch = src[pos]!;
    if (ch === '\\' && pos + 1 < src.length) {
      pos += 2;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return pos;
    }
    pos++;
  }
  return -1;
}

function findClosingDelimiter(src: string, start: number, markerChar: '*' | '_' | '~', runLen: number): number {
  let pos = start;
  let fallback = -1;
  while (pos < src.length) {
    const ch = src[pos]!;
    if (ch === '\\' && pos + 1 < src.length) {
      pos += 2;
      continue;
    }
    if (ch === '`') {
      pos = skipBacktickSpan(src, pos);
      continue;
    }
    if (ch === '[') {
      const rb = findClosingBracket(src, pos);
      if (rb !== -1 && src[rb + 1] === '(') {
        const rp = findClosingParen(src, rb + 1);
        if (rp !== -1) {
          pos = rp + 1;
          continue;
        }
      }
    }
    if (ch === markerChar) {
      let avail = 0;
      while (pos + avail < src.length && src[pos + avail] === markerChar) avail++;
      if (avail >= runLen && pos > start && !/\s/.test(src[pos - 1]!)) {
        const nextAfter = src[pos + avail];
        const wordBoundOk = markerChar !== '_' || !nextAfter || !/[A-Za-z0-9_]/.test(nextAfter);
        if (wordBoundOk) {
          if (avail === runLen) {
            return pos;
          }
          if (markerChar !== '~' && fallback === -1) {
            fallback = pos + (avail - runLen);
          }
        }
      }
      pos += avail;
      continue;
    }
    pos++;
  }
  return fallback;
}

function trimBareUrlTrailingPunct(raw: string): string {
  let s = raw;
  const pairs: Record<string, string> = { ')': '(', ']': '[', '}': '{' };
  while (s.length > 0) {
    const last = s[s.length - 1]!;
    if (/[.,;:!?'"`~，。；！？、】）》」』]/.test(last)) {
      s = s.slice(0, -1);
      continue;
    }
    const open = pairs[last];
    if (open) {
      const openCount = s.split(open).length - 1;
      const closeCount = s.split(last).length - 1;
      if (closeCount > openCount) {
        s = s.slice(0, -1);
        continue;
      }
    }
    break;
  }
  return s;
}

export function parseInlines(src: string, depth = 0): MarkdownInline[] {
  if (!src) return [];
  if (depth >= MAX_INLINE_DEPTH) return [{ type: 'text', text: src }];

  const out: MarkdownInline[] = [];
  let i = 0;

  while (i < src.length) {
    const ch = src[i]!;

    // 1) 反斜杠转义
    if (ch === '\\' && i + 1 < src.length && ASCII_PUNCT.has(src[i + 1]!)) {
      pushText(out, src[i + 1]!);
      i += 2;
      continue;
    }

    // 2) 行内代码 `code`
    if (ch === '`') {
      let ticks = 0;
      while (i + ticks < src.length && src[i + ticks] === '`') ticks++;
      let pos = i + ticks;
      let closeIdx = -1;
      while (pos < src.length) {
        if (src[pos] === '`') {
          let run = 0;
          while (pos + run < src.length && src[pos + run] === '`') run++;
          if (run === ticks) {
            closeIdx = pos;
            break;
          }
          pos += run;
        } else {
          pos++;
        }
      }
      if (closeIdx !== -1) {
        let content = src.slice(i + ticks, closeIdx).replace(/\r?\n/g, ' ');
        if (content.length >= 2 && content.startsWith(' ') && content.endsWith(' ') && content.trim().length > 0) {
          content = content.slice(1, -1);
        }
        out.push({ type: 'code', text: content });
        i = closeIdx + ticks;
        continue;
      }
      pushText(out, src.slice(i, i + ticks));
      i += ticks;
      continue;
    }

    // 3) Markdown 图片 ![alt](url) —— 严禁自动加载外部图片或渲染 <img>，只显示纯文本占位
    if (ch === '!' && src[i + 1] === '[') {
      const rb = findClosingBracket(src, i + 1);
      if (rb !== -1 && src[rb + 1] === '(') {
        const rp = findClosingParen(src, rb + 1);
        if (rp !== -1) {
          const alt = src.slice(i + 2, rb);
          const rawUrl = src.slice(rb + 2, rp);
          const safe = sanitizeSafeUrl(rawUrl);
          out.push({ type: 'image', alt, blocked: safe === null });
          i = rp + 1;
          continue;
        }
      }
    }

    // 4) Markdown 链接 [label](url)
    if (ch === '[') {
      const rb = findClosingBracket(src, i);
      if (rb !== -1 && src[rb + 1] === '(') {
        const rp = findClosingParen(src, rb + 1);
        if (rp !== -1) {
          const labelRaw = src.slice(i + 1, rb);
          const rawUrl = src.slice(rb + 2, rp);
          const label = parseInlines(labelRaw, depth + 1);
          const safe = sanitizeSafeUrl(rawUrl);
          if (safe) {
            out.push({ type: 'link', label, url: safe });
          } else {
            out.push({ type: 'blocked_link', label, reason: '已拦截不安全链接' });
          }
          i = rp + 1;
          continue;
        }
      }
    }

    // 5) 自动链接 <https://...>（只接受安全 http/https，其他 <tag> 一律原样保留作纯文本）
    if (ch === '<') {
      const m = /^<(https?:\/\/[^\s<>]+)>/i.exec(src.slice(i));
      if (m) {
        const rawAuto = m[1]!;
        const safe = sanitizeSafeUrl(rawAuto);
        if (safe) {
          out.push({ type: 'link', label: [{ type: 'text', text: rawAuto.trim() }], url: safe });
          i += m[0].length;
          continue;
        }
      }
    }

    // 6) 删除线 ~~text~~
    if (ch === '~' && src[i + 1] === '~' && i + 2 < src.length && !/\s/.test(src[i + 2]!)) {
      const closeIdx = findClosingDelimiter(src, i + 2, '~', 2);
      if (closeIdx !== -1) {
        const inner = src.slice(i + 2, closeIdx);
        out.push({ type: 'del', children: parseInlines(inner, depth + 1) });
        i = closeIdx + 2;
        continue;
      }
    }

    // 7) 粗体 / 斜体 (* / _)
    if (ch === '*' || ch === '_') {
      let avail = 0;
      while (i + avail < src.length && src[i + avail] === ch) avail++;
      const prev = i > 0 ? src[i - 1]! : '';
      const wordStartOk = ch !== '_' || !/[A-Za-z0-9_]/.test(prev);
      if (wordStartOk && avail <= 3) {
        let matched = false;
        for (let tryLen = avail; tryLen >= 1; tryLen--) {
          if (i + tryLen < src.length && !/\s/.test(src[i + tryLen]!)) {
            const closeIdx = findClosingDelimiter(src, i + tryLen, ch, tryLen);
            if (closeIdx !== -1) {
              const inner = src.slice(i + tryLen, closeIdx);
              const children = parseInlines(inner, depth + 1);
              if (tryLen === 3) {
                out.push({ type: 'strong', children: [{ type: 'em', children }] });
              } else if (tryLen === 2) {
                out.push({ type: 'strong', children });
              } else {
                out.push({ type: 'em', children });
              }
              i = closeIdx + tryLen;
              matched = true;
              break;
            }
          }
        }
        if (matched) continue;
      }
      pushText(out, src.slice(i, i + avail));
      i += avail;
      continue;
    }

    // 8) 裸露 URL https://...
    if ((ch === 'h' || ch === 'H') && (i === 0 || /[\s([{"'：:，。；、]/.test(src[i - 1]!))) {
      const m = /^https?:\/\/[^\s<>()[\]"'`]+/i.exec(src.slice(i));
      if (m) {
        const trimmed = trimBareUrlTrailingPunct(m[0]);
        const safe = sanitizeSafeUrl(trimmed);
        if (safe) {
          out.push({ type: 'link', label: [{ type: 'text', text: trimmed }], url: safe });
          i += trimmed.length;
          continue;
        }
      }
    }

    pushText(out, ch);
    i++;
  }

  return out;
}

const FENCE_OPEN_RE = /^ {0,3}(`{3,}|~{3,})(.*)$/;
const HEADING_RE = /^ {0,3}(#{1,6})(?:[ \t]+(.*?))?[ \t]*$/;
const HR_RE = /^ {0,3}(?:(\*[ \t]*){3,}|(-[ \t]*){3,}|(_[ \t]*){3,})$/;
const BLOCKQUOTE_RE = /^ {0,3}> ?(.*)$/;
const UL_RE = /^( *)([-*+])[ \t]+(.*)$/;
const OL_RE = /^( *)(\d{1,9})([.)])[ \t]+(.*)$/;
const TABLE_ALIGN_RE = /^\|?[ \t]*:?-{1,}:?[ \t]*(?:\|[ \t]*:?-{1,}:?[ \t]*)*\|?[ \t]*$/;

interface ListMarkerMatch {
  indent: number;
  ordered: boolean;
  start: number;
  contentIndent: number;
  checked: boolean | null;
  content: string;
}

function parseListMarker(line: string): ListMarkerMatch | null {
  if (HR_RE.test(line)) return null;

  let m = UL_RE.exec(line);
  if (m) {
    const indent = m[1]!.length;
    if (indent > 3 && !line.startsWith(' ')) return null;
    const rawContent = m[3]!;
    const taskMatch = /^\[( |x|X)\][ \t]+(.*)$/.exec(rawContent);
    return {
      indent,
      ordered: false,
      start: 1,
      contentIndent: indent + 2,
      checked: taskMatch ? taskMatch[1]!.toLowerCase() === 'x' : null,
      content: taskMatch ? taskMatch[2]! : rawContent,
    };
  }

  m = OL_RE.exec(line);
  if (m) {
    const indent = m[1]!.length;
    const numStr = m[2]!;
    const rawContent = m[4]!;
    const taskMatch = /^\[( |x|X)\][ \t]+(.*)$/.exec(rawContent);
    return {
      indent,
      ordered: true,
      start: Number.parseInt(numStr, 10),
      contentIndent: indent + numStr.length + 2,
      checked: taskMatch ? taskMatch[1]!.toLowerCase() === 'x' : null,
      content: taskMatch ? taskMatch[2]! : rawContent,
    };
  }

  return null;
}

function isFenceStart(line: string): boolean {
  const m = FENCE_OPEN_RE.exec(line);
  if (!m) return false;
  if (m[1]!.startsWith('`') && m[2]!.includes('`')) return false;
  return true;
}

function splitTableCells(line: string): string[] {
  let trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.slice(1);
  if (trimmed.endsWith('|') && !trimmed.endsWith('\\|')) trimmed = trimmed.slice(0, -1);

  const cells: string[] = [];
  let cur = '';
  let inCode = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (ch === '\\' && i + 1 < trimmed.length && trimmed[i + 1] === '|') {
      cur += '|';
      i++;
      continue;
    }
    if (ch === '`') {
      inCode = !inCode;
      cur += ch;
      continue;
    }
    if (ch === '|' && !inCode) {
      cells.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

function parseTableAlignments(delimiterLine: string): TableAlign[] | null {
  if (!delimiterLine.includes('|') && !delimiterLine.trim().includes('-')) return null;
  if (!TABLE_ALIGN_RE.test(delimiterLine.trim())) return null;
  const cells = splitTableCells(delimiterLine);
  if (cells.length === 0) return null;
  return cells.map((cell) => {
    const c = cell.trim();
    const left = c.startsWith(':');
    const right = c.endsWith(':');
    if (left && right) return 'center';
    if (right) return 'right';
    if (left) return 'left';
    return null;
  });
}

function isTableStart(lines: readonly string[], idx: number): boolean {
  if (idx + 1 >= lines.length) return false;
  const header = lines[idx]!;
  const delim = lines[idx + 1]!;
  if (!header.includes('|')) return false;
  const aligns = parseTableAlignments(delim);
  if (!aligns) return false;
  const headerCells = splitTableCells(header);
  return headerCells.length === aligns.length && headerCells.length > 0;
}

function startsBlock(lines: readonly string[], idx: number): boolean {
  const line = lines[idx]!;
  if (line.trim() === '') return true;
  if (isFenceStart(line)) return true;
  if (HEADING_RE.test(line)) return true;
  if (HR_RE.test(line)) return true;
  if (BLOCKQUOTE_RE.test(line)) return true;
  if (parseListMarker(line) !== null) return true;
  if (isTableStart(lines, idx)) return true;
  return false;
}

function stripLeadingIndent(line: string, count: number): string {
  let removed = 0;
  while (removed < count && removed < line.length && line[removed] === ' ') {
    removed++;
  }
  return line.slice(removed);
}

export function parseMarkdownBlocks(markdown: string, blockDepth = 0): MarkdownBlock[] {
  const normalized = markdown.replace(/\r\n?/g, '\n');
  if (!normalized.trim()) return [];

  const lines = normalized.split('\n');
  if (blockDepth >= MAX_BLOCK_DEPTH) {
    return [
      {
        type: 'paragraph',
        lines: lines.filter((l) => l.trim().length > 0).map((l) => parseInlines(l)),
      },
    ];
  }

  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;

    // 空行
    if (line.trim() === '') {
      i++;
      continue;
    }

    // 1) 围栏代码块
    const fenceMatch = FENCE_OPEN_RE.exec(line);
    if (fenceMatch && !(fenceMatch[1]!.startsWith('`') && fenceMatch[2]!.includes('`'))) {
      const fenceChar = fenceMatch[1]![0]!;
      const fenceLen = fenceMatch[1]!.length;
      const language = fenceMatch[2]!.trim() || null;
      const codeLines: string[] = [];
      i++;
      while (i < lines.length) {
        const cur = lines[i]!;
        const closeRe = new RegExp(`^ {0,3}${fenceChar}{${fenceLen},}[ \\t]*$`);
        if (closeRe.test(cur)) {
          i++;
          break;
        }
        codeLines.push(cur);
        i++;
      }
      blocks.push({ type: 'code_block', language, code: codeLines.join('\n') });
      continue;
    }

    // 2) ATX 标题 h1-h6
    const headingMatch = HEADING_RE.exec(line);
    if (headingMatch && (headingMatch[2] !== undefined || line.trim().length === headingMatch[1]!.length)) {
      const level = headingMatch[1]!.length as 1 | 2 | 3 | 4 | 5 | 6;
      let content = (headingMatch[2] ?? '').trim();
      content = content.replace(/[ \t]+#+[ \t]*$/, '').replace(/^#+$/, '').trim();
      blocks.push({ type: 'heading', level, inlines: parseInlines(content) });
      i++;
      continue;
    }

    // 3) 分割线
    if (HR_RE.test(line)) {
      blocks.push({ type: 'hr' });
      i++;
      continue;
    }

    // 4) 引用块
    if (BLOCKQUOTE_RE.test(line)) {
      const innerLines: string[] = [];
      while (i < lines.length) {
        const cur = lines[i]!;
        const qm = BLOCKQUOTE_RE.exec(cur);
        if (qm) {
          innerLines.push(qm[1]!);
          i++;
          continue;
        }
        if (cur.trim() !== '' && !startsBlock(lines, i)) {
          innerLines.push(cur);
          i++;
          continue;
        }
        break;
      }
      blocks.push({ type: 'blockquote', blocks: parseMarkdownBlocks(innerLines.join('\n'), blockDepth + 1) });
      continue;
    }

    // 5) 表格
    if (isTableStart(lines, i)) {
      const headerCells = splitTableCells(lines[i]!);
      const alignments = parseTableAlignments(lines[i + 1]!)!;
      const headers = headerCells.map((c) => parseInlines(c));
      const rows: MarkdownInline[][][] = [];
      i += 2;
      while (i < lines.length) {
        const cur = lines[i]!;
        if (cur.trim() === '' || !cur.includes('|') || startsBlock(lines, i)) break;
        const rawCells = splitTableCells(cur);
        const normalizedRow: MarkdownInline[][] = [];
        for (let col = 0; col < headers.length; col++) {
          normalizedRow.push(parseInlines(rawCells[col] ?? ''));
        }
        rows.push(normalizedRow);
        i++;
      }
      blocks.push({ type: 'table', alignments, headers, rows });
      continue;
    }

    // 6) 有序 / 无序列表（支持嵌套与任务列表）
    const firstList = parseListMarker(line);
    if (firstList && firstList.indent <= 3) {
      const ordered = firstList.ordered;
      const start = firstList.start;
      const baseIndent = firstList.indent;
      const items: MarkdownListItem[] = [];

      while (i < lines.length) {
        const curMarker = parseListMarker(lines[i]!);
        if (!curMarker || curMarker.indent !== baseIndent || curMarker.ordered !== ordered) {
          break;
        }

        const itemLines: string[] = [curMarker.content];
        const checked = curMarker.checked;
        i++;

        while (i < lines.length) {
          const nextLine = lines[i]!;
          if (nextLine.trim() === '') {
            // 如果空行后面是更深缩进内容，或同级同类列表项，继续；否则列表结束
            let lookAhead = i + 1;
            while (lookAhead < lines.length && lines[lookAhead]!.trim() === '') lookAhead++;
            if (lookAhead >= lines.length) {
              i = lookAhead;
              break;
            }
            const nextNonEmpty = lines[lookAhead]!;
            const nextMarker = parseListMarker(nextNonEmpty);
            const nextSpaces = /^ */.exec(nextNonEmpty)![0]!.length;
            if (nextSpaces >= curMarker.contentIndent) {
              while (i < lookAhead) {
                itemLines.push('');
                i++;
              }
              continue;
            }
            if (nextMarker && nextMarker.indent === baseIndent && nextMarker.ordered === ordered) {
              i = lookAhead;
            }
            break;
          }

          const nextMarker = parseListMarker(nextLine);
          if (nextMarker && nextMarker.indent <= baseIndent) {
            break;
          }
          const leadingSpaces = /^ */.exec(nextLine)![0]!.length;
          if (leadingSpaces >= curMarker.contentIndent || (nextMarker && nextMarker.indent > baseIndent)) {
            itemLines.push(stripLeadingIndent(nextLine, curMarker.contentIndent));
            i++;
            continue;
          }
          if (!startsBlock(lines, i)) {
            itemLines.push(nextLine.trimStart());
            i++;
            continue;
          }
          break;
        }

        const itemBlocks = parseMarkdownBlocks(itemLines.join('\n'), blockDepth + 1);
        items.push({ checked, blocks: itemBlocks });
      }

      blocks.push({ type: 'list', ordered, start, items });
      continue;
    }

    // 7) 段落
    const paraLines: MarkdownInline[][] = [];
    while (i < lines.length) {
      const cur = lines[i]!;
      if (cur.trim() === '') break;
      if (paraLines.length > 0 && startsBlock(lines, i)) break;
      const cleanedLine = cur.replace(/ {2,}$/, '').replace(/\\$/, '');
      paraLines.push(parseInlines(cleanedLine));
      i++;
    }
    if (paraLines.length > 0) {
      blocks.push({ type: 'paragraph', lines: paraLines });
    } else {
      i++;
    }
  }

  return blocks;
}
