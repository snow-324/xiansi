import { makeStyles, mergeClasses, tokens } from '@fluentui/react-components';
import { Fragment, useMemo, type CSSProperties } from 'react';
import { parseMarkdownBlocks, type MarkdownBlock, type MarkdownInline, type TableAlign } from './markdown';
import { revealUnsafe } from './untrusted';
import { UntrustedText, WarningList } from './UntrustedText';

const useStyles = makeStyles({
  root: {
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
    minWidth: 0,
    maxWidth: '100%',
  },
  h1: {
    margin: '6px 0 2px 0',
    fontSize: '20px',
    lineHeight: '28px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
  },
  h2: {
    margin: '6px 0 2px 0',
    fontSize: '18px',
    lineHeight: '26px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
  },
  h3: {
    margin: '4px 0 2px 0',
    fontSize: '16px',
    lineHeight: '24px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
  },
  h4: {
    margin: '4px 0 2px 0',
    fontSize: '15px',
    lineHeight: '22px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground1,
  },
  h5: {
    margin: '2px 0',
    fontSize: '14px',
    lineHeight: '20px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground2,
  },
  h6: {
    margin: '2px 0',
    fontSize: '13px',
    lineHeight: '20px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorNeutralForeground3,
  },
  p: {
    margin: 0,
    overflowWrap: 'anywhere',
  },
  blockquote: {
    margin: 0,
    padding: '6px 12px',
    borderLeft: `3px solid ${tokens.colorBrandStroke1}`,
    backgroundColor: tokens.colorNeutralBackground2,
    borderRadius: '0 6px 6px 0',
    color: tokens.colorNeutralForeground2,
    display: 'flex',
    flexDirection: 'column',
    gap: '6px',
  },
  list: {
    margin: 0,
    paddingLeft: '22px',
    display: 'flex',
    flexDirection: 'column',
    gap: '4px',
  },
  listItem: {
    minWidth: 0,
    overflowWrap: 'anywhere',
  },
  taskItem: {
    listStyleType: 'none',
    marginLeft: '-18px',
    display: 'flex',
    alignItems: 'flex-start',
    gap: '6px',
  },
  taskBox: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: '13px',
    lineHeight: '22px',
    color: tokens.colorBrandForeground1,
    userSelect: 'none',
    flexShrink: 0,
  },
  inlineCode: {
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: '0.9em',
    padding: '1px 5px',
    borderRadius: '4px',
    backgroundColor: tokens.colorNeutralBackground3,
    border: `1px solid ${tokens.colorNeutralStroke3}`,
    overflowWrap: 'anywhere',
  },
  codeBlockWrap: {
    borderRadius: '8px',
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: tokens.colorNeutralBackground3,
    overflow: 'hidden',
    maxWidth: '100%',
  },
  codeHeader: {
    padding: '4px 10px',
    fontSize: '11px',
    lineHeight: '16px',
    fontFamily: tokens.fontFamilyMonospace,
    color: tokens.colorNeutralForeground3,
    backgroundColor: tokens.colorNeutralBackground2,
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
  },
  pre: {
    margin: 0,
    padding: '10px 12px',
    overflowX: 'auto',
    fontFamily: tokens.fontFamilyMonospace,
    fontSize: '12.5px',
    lineHeight: '1.55',
    color: tokens.colorNeutralForeground1,
  },
  hr: {
    border: 'none',
    borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
    margin: '4px 0',
  },
  tableWrap: {
    width: '100%',
    overflowX: 'auto',
  },
  table: {
    borderCollapse: 'collapse',
    width: '100%',
    fontSize: '13px',
    lineHeight: '1.55',
  },
  th: {
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    padding: '6px 10px',
    backgroundColor: tokens.colorNeutralBackground2,
    fontWeight: tokens.fontWeightSemibold,
    textAlign: 'left',
  },
  td: {
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    padding: '6px 10px',
    verticalAlign: 'top',
  },
  link: {
    color: tokens.colorBrandForeground1,
    textDecoration: 'underline',
    overflowWrap: 'anywhere',
  },
  blockedLink: {
    color: tokens.colorNeutralForeground3,
    textDecoration: 'line-through',
    overflowWrap: 'anywhere',
  },
  blockedHint: {
    fontSize: '12px',
    color: tokens.colorPaletteMarigoldForeground2,
    marginLeft: '4px',
  },
  imagePlaceholder: {
    display: 'inline-block',
    padding: '1px 6px',
    borderRadius: '4px',
    backgroundColor: tokens.colorNeutralBackground2,
    border: `1px solid ${tokens.colorNeutralStroke2}`,
    fontSize: '12px',
    color: tokens.colorNeutralForeground2,
  },
  proseSpan: {
    wordBreak: 'normal',
    overflowWrap: 'anywhere',
  },
});

export interface SafeMarkdownProps {
  text: string;
  className?: string;
  'data-testid'?: string;
}

/**
 * 安全的 Markdown 渲染组件：
 * - 纯 AST 解析并直接生成 React 元素（严禁 `innerHTML` / `dangerouslySetInnerHTML`，满足 CSP Trusted Types）；
 * - 严禁解析或执行原始 HTML 标签（`<script>`、`<img>`、`<b>` 等一律按字面纯文本渲染）；
 * - 严禁 `javascript:`、`data:`、`vbscript:`、`file:` 等危险链接，也严禁自动加载外部图片；
 * - 所有叶子文本均经 `<UntrustedText>` 隔离，保留 BiDi/零宽/控制字符可视化标记与统一告警。
 */
export function SafeMarkdown({ text, className, 'data-testid': testId }: SafeMarkdownProps) {
  const s = useStyles();
  const { blocks, warnings } = useMemo(() => {
    const parsed = parseMarkdownBlocks(text);
    const detected = revealUnsafe(text, { multiline: true }).warnings.filter((w) => w !== 'newline');
    return { blocks: parsed, warnings: detected };
  }, [text]);

  return (
    <div className={mergeClasses(s.root, className)} data-testid={testId} data-safe-markdown="true">
      {blocks.map((block, idx) => (
        <BlockView key={idx} block={block} />
      ))}
      {warnings.length > 0 && <WarningList local={warnings} />}
    </div>
  );
}

function BlockView({ block }: { block: MarkdownBlock }) {
  const s = useStyles();

  switch (block.type) {
    case 'heading': {
      const children = <InlineList nodes={block.inlines} />;
      switch (block.level) {
        case 1:
          return <h1 className={s.h1}>{children}</h1>;
        case 2:
          return <h2 className={s.h2}>{children}</h2>;
        case 3:
          return <h3 className={s.h3}>{children}</h3>;
        case 4:
          return <h4 className={s.h4}>{children}</h4>;
        case 5:
          return <h5 className={s.h5}>{children}</h5>;
        case 6:
          return <h6 className={s.h6}>{children}</h6>;
      }
      break;
    }

    case 'paragraph':
      return (
        <p className={s.p}>
          {block.lines.map((line, idx) => (
            <Fragment key={idx}>
              {idx > 0 && <br />}
              <InlineList nodes={line} />
            </Fragment>
          ))}
        </p>
      );

    case 'code_block': {
      const codeLines = block.code.replace(/\t/g, '    ').split('\n');
      return (
        <div className={s.codeBlockWrap}>
          {block.language && (
            <div className={s.codeHeader}>
              <UntrustedText text={block.language} showWarnings={false} className={s.proseSpan} />
            </div>
          )}
          <pre className={s.pre}>
            <code>
              {codeLines.map((codeLine, idx) => (
                <Fragment key={idx}>
                  {idx > 0 && '\n'}
                  <UntrustedText text={codeLine} showWarnings={false} className={s.proseSpan} />
                </Fragment>
              ))}
            </code>
          </pre>
        </div>
      );
    }

    case 'blockquote':
      return (
        <blockquote className={s.blockquote}>
          {block.blocks.map((b, idx) => (
            <BlockView key={idx} block={b} />
          ))}
        </blockquote>
      );

    case 'list': {
      const Tag = block.ordered ? 'ol' : 'ul';
      return (
        <Tag className={s.list} start={block.ordered && block.start !== 1 ? block.start : undefined}>
          {block.items.map((item, idx) => {
            const isTask = item.checked !== null;
            return (
              <li key={idx} className={mergeClasses(s.listItem, isTask && s.taskItem)}>
                {isTask && (
                  <span className={s.taskBox} aria-label={item.checked ? '已完成' : '未完成'}>
                    {item.checked ? '[x]' : '[ ]'}
                  </span>
                )}
                <div style={{ minWidth: 0, flexGrow: 1 }}>
                  {item.blocks.map((b, bIdx) => (
                    <BlockView key={bIdx} block={b} />
                  ))}
                </div>
              </li>
            );
          })}
        </Tag>
      );
    }

    case 'hr':
      return <hr className={s.hr} />;

    case 'table':
      return (
        <div className={s.tableWrap}>
          <table className={s.table}>
            <thead>
              <tr>
                {block.headers.map((cell, colIdx) => (
                  <th key={colIdx} className={s.th} style={alignStyle(block.alignments[colIdx])}>
                    <InlineList nodes={cell} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {block.rows.map((row, rIdx) => (
                <tr key={rIdx}>
                  {row.map((cell, colIdx) => (
                    <td key={colIdx} className={s.td} style={alignStyle(block.alignments[colIdx])}>
                      <InlineList nodes={cell} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
  }
}

function alignStyle(align: TableAlign | undefined): CSSProperties | undefined {
  if (!align) return undefined;
  return { textAlign: align };
}

function InlineList({ nodes }: { nodes: readonly MarkdownInline[] }) {
  const s = useStyles();
  return (
    <>
      {nodes.map((node, idx) => {
        switch (node.type) {
          case 'text':
            return <UntrustedText key={idx} text={node.text} showWarnings={false} className={s.proseSpan} />;
          case 'code':
            return (
              <code key={idx} className={s.inlineCode}>
                <UntrustedText text={node.text} showWarnings={false} className={s.proseSpan} />
              </code>
            );
          case 'strong':
            return (
              <strong key={idx}>
                <InlineList nodes={node.children} />
              </strong>
            );
          case 'em':
            return (
              <em key={idx}>
                <InlineList nodes={node.children} />
              </em>
            );
          case 'del':
            return (
              <del key={idx}>
                <InlineList nodes={node.children} />
              </del>
            );
          case 'link':
            return (
              <a
                key={idx}
                href={node.url}
                target="_blank"
                rel="noopener noreferrer"
                className={s.link}
                title={node.url}
              >
                <InlineList nodes={node.label} />
              </a>
            );
          case 'blocked_link':
            return (
              <span key={idx} data-blocked-link="true" title={node.reason}>
                <span className={s.blockedLink}>
                  <InlineList nodes={node.label} />
                </span>
                <span className={s.blockedHint}>（{node.reason}）</span>
              </span>
            );
          case 'image':
            return (
              <span key={idx} className={s.imagePlaceholder} data-blocked-image="true">
                [{node.blocked ? '已拦截图片' : '图片'}
                {node.alt ? '：' : ''}
                {node.alt && <UntrustedText text={node.alt} showWarnings={false} className={s.proseSpan} />}]
              </span>
            );
        }
      })}
    </>
  );
}
