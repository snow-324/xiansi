import { makeStyles, mergeClasses, Text, tokens } from '@fluentui/react-components';
import type { ReactNode } from 'react';

const useStyles = makeStyles({
  // 编辑部简报分节：以克制留白、衬线小标题与 1px 暖细线代替厚重卡片盒子
  section: {
    display: 'flex',
    flexDirection: 'column',
    gap: '14px',
    paddingTop: '20px',
    paddingBottom: '8px',
    borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
    backgroundColor: 'transparent',
  },
  sectionCompact: {
    paddingTop: '14px',
    gap: '10px',
  },
  head: {
    display: 'flex',
    alignItems: 'baseline',
    justifyContent: 'space-between',
    gap: tokens.spacingHorizontalM,
    flexWrap: 'wrap',
  },
  titleGroup: {
    display: 'flex',
    flexDirection: 'column',
    gap: '3px',
    minWidth: 0,
  },
  title: {
    fontSize: '18px',
    lineHeight: '26px',
    fontWeight: tokens.fontWeightSemibold,
    letterSpacing: '-0.01em',
    color: tokens.colorNeutralForeground1,
  },
  subtitle: {
    fontSize: '13px',
    lineHeight: '20px',
    color: tokens.colorNeutralForeground3,
  },
  actions: {
    display: 'flex',
    alignItems: 'center',
    gap: tokens.spacingHorizontalS,
    flexWrap: 'wrap',
  },
  dl: {
    display: 'grid',
    gridTemplateColumns: 'max-content minmax(0, 1fr)',
    columnGap: tokens.spacingHorizontalL,
    rowGap: '7px',
    margin: 0,
    fontSize: tokens.fontSizeBase200,
    fontVariantNumeric: 'tabular-nums',
  },
  dt: {
    color: tokens.colorNeutralForeground3,
    whiteSpace: 'nowrap',
  },
  dd: {
    margin: 0,
    minWidth: 0,
    overflowWrap: 'anywhere',
    color: tokens.colorNeutralForeground1,
  },
});

export function Section({
  id,
  title,
  subtitle,
  actions,
  children,
  className,
  compact,
  testId,
}: {
  id?: string;
  title: string;
  subtitle?: string;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  compact?: boolean;
  testId?: string;
}) {
  const s = useStyles();
  return (
    <section id={id} className={mergeClasses(s.section, compact && s.sectionCompact, className)} data-testid={testId}>
      <div className={s.head}>
        <div className={s.titleGroup}>
          <Text as="h2" className={s.title}>
            {title}
          </Text>
          {subtitle && <Text className={s.subtitle}>{subtitle}</Text>}
        </div>
        {actions && <div className={s.actions}>{actions}</div>}
      </div>
      {children}
    </section>
  );
}

export function KeyValues({ items, testId }: { items: Array<[string, ReactNode] | false | null | undefined | ''>; testId?: string }) {
  const s = useStyles();
  const rows = items.filter((x): x is [string, ReactNode] => Array.isArray(x));
  return (
    <dl className={s.dl} data-testid={testId}>
      {rows.map(([k, v]) => (
        <Row key={k} k={k} v={v} />
      ))}
    </dl>
  );
}

function Row({ k, v }: { k: string; v: ReactNode }) {
  const s = useStyles();
  return (
    <>
      <dt className={s.dt}>{k}</dt>
      <dd className={s.dd}>{v}</dd>
    </>
  );
}
