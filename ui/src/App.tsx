import { lazy, Suspense, useEffect, useState, type ReactElement } from 'react';
import {
  CounterBadge,
  FluentProvider,
  makeStaticStyles,
  makeStyles,
  mergeClasses,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Tab,
  TabList,
  tokens,
  Tooltip,
} from '@fluentui/react-components';
import {
  Archive20Regular,
  Board20Regular,
  CheckmarkSquare20Regular,
  Desktop16Regular,
  Home20Regular,
  Search16Regular,
  Settings20Regular,
  Tv20Regular,
  WeatherMoon16Regular,
  WeatherSunny16Regular,
} from '@fluentui/react-icons';
import type { Bridge } from './bridge/client';
import { BridgeProvider, useBridgeEvent, useOverview } from './bridge/react';
import { LIFE_LABELS } from './format';
import { useSystemTheme, type ThemeMode } from './theme';
import { EmergencyControl } from './components/EmergencyControl';
import { CommandBox, type CommandDraftRequest, type PendingCommandState } from './components/CommandBox';
import { CommandPalette } from './components/CommandPalette';
import { LifeOrb } from './components/LifeOrb';
import { OverviewPage } from './pages/OverviewPage';
import { WorkspacePage } from './pages/WorkspacePage';
import { CardsPage } from './pages/CardsPage';
import { DeliverablesPanel } from './pages/DeliverablesPanel';
import { JournalPage } from './pages/JournalPage';
import { MemoryPage } from './pages/MemoryPage';
import { AuditPage } from './pages/AuditPage';
import { SettingsPage } from './pages/SettingsPage';
import { SkillsPanel } from './pages/SkillsPanel';
import { VirtualDesktopPanel } from './pages/VirtualDesktopPanel';
import { BiliChannelPanel } from './pages/BiliChannelPanel';
import { QqChannelPanel } from './pages/QqChannelPanel';
import { UntrustedText } from './text/UntrustedText';

export type PageName =
  | 'overview'
  | 'workspace'
  | 'cards'
  | 'deliverables'
  | 'virtual_desktop'
  | 'bilibili'
  | 'qq'
  | 'skills'
  | 'memory'
  | 'audit'
  | 'journal'
  | 'settings';

type DomainId = 'overview' | 'inbox' | 'activity' | 'channels' | 'archive' | 'settings';

interface DomainConfig {
  id: DomainId;
  label: string;
  fullTitle: string;
  icon: ReactElement;
  defaultPage: PageName;
  pages: PageName[];
}

const OVERVIEW_DOMAIN: DomainConfig = {
  id: 'overview',
  label: '总览',
  fullTitle: '今日简报',
  icon: <Home20Regular />,
  defaultPage: 'overview',
  pages: ['overview'],
};

const DOMAINS: DomainConfig[] = [
  OVERVIEW_DOMAIN,
  { id: 'inbox', label: '事项', fullTitle: '待决事项', icon: <CheckmarkSquare20Regular />, defaultPage: 'cards', pages: ['cards', 'deliverables'] },
  { id: 'activity', label: '活动', fullTitle: '运行活动', icon: <Board20Regular />, defaultPage: 'workspace', pages: ['workspace', 'virtual_desktop', 'journal'] },
  // 独立渠道一级入口（B 站与 QQ 并列直达，页内清晰切换）
  { id: 'channels', label: '渠道', fullTitle: '社交渠道', icon: <Tv20Regular />, defaultPage: 'bilibili', pages: ['bilibili', 'qq'] },
  { id: 'archive', label: '档案', fullTitle: '记忆与审计', icon: <Archive20Regular />, defaultPage: 'memory', pages: ['memory', 'skills', 'audit'] },
  { id: 'settings', label: '设置', fullTitle: '设置与护栏', icon: <Settings20Regular />, defaultPage: 'settings', pages: ['settings'] },
];

const ALL_PAGES: PageName[] = [
  'overview',
  'cards',
  'deliverables',
  'workspace',
  'virtual_desktop',
  'bilibili',
  'qq',
  'journal',
  'memory',
  'skills',
  'audit',
  'settings',
];

const PAGE_TITLES: Record<PageName, string> = {
  overview: '总览',
  cards: '待确认卡片',
  deliverables: '成果交付',
  workspace: '工作视图',
  virtual_desktop: '虚拟桌面',
  bilibili: 'B 站渠道',
  qq: 'QQ 渠道',
  journal: '思考日志',
  memory: '记忆管理',
  skills: '技能管理',
  audit: '审计日志',
  settings: '设置',
};

function domainOf(page: PageName): DomainConfig {
  return DOMAINS.find((d) => d.pages.includes(page)) ?? OVERVIEW_DOMAIN;
}

const useGlobalStyles = makeStaticStyles({
  'html, body, #root': {
    margin: 0,
    padding: 0,
    height: '100%',
    overflow: 'hidden',
    WebkitFontSmoothing: 'antialiased',
    MozOsxFontSmoothing: 'grayscale',
    textRendering: 'optimizeLegibility',
  },
});

const useStyles = makeStyles({
  // 零遮罩抽屉桌面架构：左侧 60px 固定图标导轨 + 右侧纯白主画布
  appShell: {
    height: '100vh',
    minHeight: '100vh',
    display: 'flex',
    flexDirection: 'row',
    backgroundColor: tokens.colorNeutralBackground1,
    color: tokens.colorNeutralForeground1,
    overflow: 'hidden',
  },
  // 左侧 60px 固定图标导轨
  rail: {
    width: '60px',
    flexShrink: 0,
    height: '100%',
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingTop: '14px',
    paddingBottom: '12px',
    boxSizing: 'border-box',
    backgroundColor: tokens.colorNeutralBackground1,
    borderRight: `1px solid ${tokens.colorNeutralStroke2}`,
    zIndex: 10,
    '@media (max-width: 520px)': {
      width: '50px',
    },
  },
  railTop: {
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    gap: '14px',
    width: '100%',
  },
  brandOrbBtn: {
    border: 'none',
    backgroundColor: 'transparent',
    padding: '2px',
    borderRadius: '999px',
    cursor: 'pointer',
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
  },
  railNav: {
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    gap: '4px',
    width: '100%',
    paddingLeft: '6px',
    paddingRight: '6px',
    boxSizing: 'border-box',
  },
  railItem: {
    position: 'relative',
    width: '100%',
    minHeight: '44px',
    padding: '5px 2px',
    borderRadius: '8px',
    border: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground3,
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    justifyContent: 'center',
    gap: '2px',
    cursor: 'pointer',
    fontFamily: 'inherit',
    transitionProperty: 'color, background-color',
    transitionDuration: '140ms',
    ':hover': {
      color: tokens.colorNeutralForeground1,
      backgroundColor: tokens.colorNeutralBackground3,
    },
  },
  railItemActive: {
    color: tokens.colorBrandForeground1,
    backgroundColor: tokens.colorBrandBackground2,
    ':hover': {
      color: tokens.colorBrandForeground1,
      backgroundColor: tokens.colorBrandBackground2,
    },
  },
  railLabel: {
    fontSize: '10px',
    lineHeight: '12px',
    letterSpacing: '0.02em',
    whiteSpace: 'nowrap',
  },
  railBadge: {
    position: 'absolute',
    top: '3px',
    right: '4px',
    minWidth: '15px',
    height: '15px',
    padding: '0 4px',
    borderRadius: '999px',
    backgroundColor: '#B83227',
    color: '#FBF9F5',
    fontSize: '10px',
    lineHeight: '15px',
    fontWeight: tokens.fontWeightSemibold,
    fontVariantNumeric: 'tabular-nums',
    textAlign: 'center',
  },
  railBottom: {
    display: 'flex',
    flexDirection: 'column',
    alignItems: 'center',
    gap: '8px',
    width: '100%',
    paddingTop: '8px',
    borderTop: `1px solid ${tokens.colorNeutralStroke3}`,
  },
  railUtilBtn: {
    width: '36px',
    height: '32px',
    borderRadius: '6px',
    border: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground3,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    cursor: 'pointer',
    transitionProperty: 'color, background-color',
    transitionDuration: '140ms',
    ':hover': {
      color: tokens.colorNeutralForeground1,
      backgroundColor: tokens.colorNeutralBackground3,
    },
  },
  themeStack: {
    display: 'flex',
    flexDirection: 'column',
    gap: '2px',
    padding: '2px',
    borderRadius: '8px',
    backgroundColor: tokens.colorNeutralBackground3,
  },
  themeIconBtn: {
    width: '28px',
    height: '24px',
    borderRadius: '5px',
    border: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground3,
    display: 'inline-flex',
    alignItems: 'center',
    justifyContent: 'center',
    cursor: 'pointer',
    padding: 0,
    transitionProperty: 'color, background-color',
    transitionDuration: '120ms',
  },
  themeIconBtnActive: {
    backgroundColor: tokens.colorNeutralBackground1,
    color: tokens.colorNeutralForeground1,
    boxShadow: tokens.shadow2,
  },
  // 右侧主工作阅读列
  workspaceCol: {
    flexGrow: 1,
    minWidth: 0,
    height: '100%',
    display: 'flex',
    flexDirection: 'column',
    backgroundColor: tokens.colorNeutralBackground1,
    overflow: 'hidden',
  },
  // 单行极简刊头顶栏（零装饰、零胶囊）
  topBar: {
    flexShrink: 0,
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '16px',
    padding: '0 32px',
    height: '52px',
    boxSizing: 'border-box',
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
    '@media (max-width: 720px)': {
      padding: '0 16px',
      gap: '10px',
    },
  },
  topLeft: {
    display: 'flex',
    alignItems: 'baseline',
    gap: '10px',
    minWidth: 0,
  },
  mastTitle: {
    fontSize: '16px',
    lineHeight: '22px',
    fontWeight: tokens.fontWeightSemibold,
    letterSpacing: '-0.01em',
    color: tokens.colorNeutralForeground1,
    whiteSpace: 'nowrap',
  },
  mastSep: {
    color: tokens.colorNeutralStroke1,
    fontSize: '12px',
    '@media (max-width: 480px)': {
      display: 'none',
    },
  },
  mastWhisper: {
    fontSize: '12px',
    color: tokens.colorNeutralForeground3,
    whiteSpace: 'nowrap',
    overflow: 'hidden',
    textOverflow: 'ellipsis',
    '@media (max-width: 480px)': {
      display: 'none',
    },
  },
  topRight: {
    display: 'flex',
    alignItems: 'center',
    gap: '12px',
    flexShrink: 0,
  },
  criticalCue: {
    fontSize: '12px',
    fontWeight: tokens.fontWeightSemibold,
    color: tokens.colorPaletteRedForeground1,
    whiteSpace: 'nowrap',
  },
  // 页内水平分组标签栏（仅在「事项 / 活动 / 档案」多子页域出现，取代抽屉）
  subTabBar: {
    flexShrink: 0,
    padding: '2px 32px 0 32px',
    borderBottom: `1px solid ${tokens.colorNeutralStroke3}`,
    backgroundColor: tokens.colorNeutralBackground1,
    '@media (max-width: 720px)': {
      padding: '2px 16px 0 16px',
      overflowX: 'auto',
    },
  },
  subTabLabel: {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    whiteSpace: 'nowrap',
  },
  // 独立滚动主画布
  scrollArea: {
    flexGrow: 1,
    overflowY: 'auto',
    minHeight: 0,
  },
  mainBriefing: {
    padding: '24px 36px 28px 36px',
    maxWidth: '900px',
    width: '100%',
    boxSizing: 'border-box',
    margin: '0 auto',
    display: 'flex',
    flexDirection: 'column',
    gap: '18px',
    '@media (max-width: 720px)': {
      padding: '16px 16px 20px 16px',
    },
  },
  mainPage: {
    padding: '22px 36px 28px 36px',
    maxWidth: '1040px',
    width: '100%',
    boxSizing: 'border-box',
    margin: '0 auto',
    display: 'flex',
    flexDirection: 'column',
    gap: '20px',
    '@media (max-width: 720px)': {
      padding: '16px 16px 20px 16px',
    },
  },
  notices: {
    display: 'flex',
    flexDirection: 'column',
    gap: '8px',
  },
  // 底部轻量常驻指令条
  dockWrap: {
    flexShrink: 0,
    borderTop: `1px solid ${tokens.colorNeutralStroke3}`,
    backgroundColor: tokens.colorNeutralBackground1,
    padding: '10px 36px 12px 36px',
    '@media (max-width: 720px)': {
      padding: '8px 16px 10px 16px',
    },
  },
  dockInner: {
    maxWidth: '900px',
    width: '100%',
    margin: '0 auto',
  },
  // 供键盘与读屏直达全部 10 个子视图的语义索引（仅收录当前未在页内显式渲染的子页，绝无重复 tab）
  srOnly: {
    position: 'absolute',
    width: '1px',
    height: '1px',
    padding: 0,
    margin: '-1px',
    overflow: 'hidden',
    clip: 'rect(0, 0, 0, 0)',
    whiteSpace: 'nowrap',
    border: 0,
  },
});

const DevToolbar =
  import.meta.env.DEV || import.meta.env.VITE_XIANSI_DEMO === '1'
    ? lazy(() => import('./components/DevToolbar'))
    : null;

interface NoticeItem {
  id: number;
  level: 'info' | 'warning' | 'error';
  text: string;
}

export function App({ bridge }: { bridge: Bridge | null }) {
  const { theme, mode, setMode } = useSystemTheme();
  if (!bridge) {
    return (
      <FluentProvider theme={theme}>
        <div style={{ padding: '48px 24px', maxWidth: '520px', margin: '0 auto' }}>
          <MessageBar intent="info" layout="multiline">
            <MessageBarBody>
              <MessageBarTitle>请从闲思托盘打开控制台</MessageBarTitle>
              这个页面只在闲思桌面壳（WebView2）内运行，不连接任何外部网络。
            </MessageBarBody>
          </MessageBar>
        </div>
      </FluentProvider>
    );
  }
  return (
    <FluentProvider theme={theme}>
      <BridgeProvider bridge={bridge}>
        <Shell isMock={bridge.kind === 'mock'} themeMode={mode} onThemeModeChange={setMode} />
      </BridgeProvider>
    </FluentProvider>
  );
}

function Shell({
  isMock,
  themeMode,
  onThemeModeChange,
}: {
  isMock?: boolean;
  themeMode: ThemeMode;
  onThemeModeChange: (m: ThemeMode) => void;
}) {
  useGlobalStyles();
  const s = useStyles();
  const { overview, error, reload } = useOverview();
  const [page, setPage] = useState<PageName>('overview');
  const [lastPageByDomain, setLastPageByDomain] = useState<Record<DomainId, PageName>>({
    overview: 'overview',
    inbox: 'cards',
    activity: 'workspace',
    channels: 'bilibili',
    archive: 'memory',
    settings: 'settings',
  });
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [notices, setNotices] = useState<NoticeItem[]>([]);
  const [pendingCommand, setPendingCommand] = useState<PendingCommandState | null>(null);
  const [draftRequest, setDraftRequest] = useState<CommandDraftRequest | null>(null);

  useBridgeEvent('notice', (n) => {
    setNotices((list) => [...list.slice(-4), { id: Date.now() + Math.random(), level: n.level, text: n.text }]);
  });

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const pendingTotal = overview ? overview.pending.escalation + overview.pending.delete : 0;
  const life = overview?.life.state ?? 'sleeping';
  const activeDomain = domainOf(page);

  const handleSelectPage = (next: PageName) => {
    const dom = domainOf(next);
    setPage(next);
    setLastPageByDomain((prev) => ({ ...prev, [dom.id]: next }));
  };

  const handleSelectDomain = (dom: DomainConfig) => {
    if (dom.pages.length === 1) {
      handleSelectPage(dom.defaultPage);
      return;
    }
    const preferred = lastPageByDomain[dom.id];
    handleSelectPage(dom.pages.includes(preferred) ? preferred : dom.defaultPage);
  };

  const handleQuickPrompt = (text: string) => {
    setDraftRequest({ text, seq: Date.now() });
  };

  // 当前在导轨或页内分组栏里已渲染为可见 role="tab" 的页面集合（动态收集所有单页一级导轨域）
  const directRailPages = DOMAINS.filter((d) => d.pages.length === 1).map((d) => d.defaultPage);
  const visibleTabPages = new Set<PageName>([
    ...directRailPages,
    ...(activeDomain.pages.length > 1 ? activeDomain.pages : []),
  ]);
  const hiddenIndexPages = ALL_PAGES.filter((p) => !visibleTabPages.has(p));

  return (
    <div className={s.appShell}>
      {/* 左侧 60px 固定图标导轨（零抽屉） */}
      <aside className={s.rail} aria-label="主导航导轨">
        <div className={s.railTop}>
          <Tooltip content="闲思 · 回到今日简报" relationship="label" positioning="after">
            <button
              type="button"
              className={s.brandOrbBtn}
              aria-label="闲思"
              onClick={() => handleSelectPage('overview')}
            >
              <LifeOrb state={life} size={30} thinking={pendingCommand != null} />
            </button>
          </Tooltip>

          <nav className={s.railNav} aria-label="控制台域导航">
            {DOMAINS.map((dom) => {
              const active = activeDomain.id === dom.id;
              const isDirectTab = dom.pages.length === 1;
              return (
                <Tooltip key={dom.id} content={dom.fullTitle} relationship="label" positioning="after">
                  <button
                    type="button"
                    role={isDirectTab ? 'tab' : undefined}
                    aria-selected={isDirectTab ? active : undefined}
                    aria-current={!isDirectTab && active ? 'page' : undefined}
                    aria-label={isDirectTab ? PAGE_TITLES[dom.defaultPage] : dom.label}
                    className={mergeClasses(s.railItem, active && s.railItemActive)}
                    onClick={() => handleSelectDomain(dom)}
                    data-testid={`rail-${dom.id}`}
                  >
                    {dom.icon}
                    <span className={s.railLabel}>{dom.label}</span>
                    {dom.id === 'inbox' && pendingTotal > 0 && (
                      <span className={s.railBadge} aria-hidden="true">
                        {pendingTotal > 99 ? '99+' : pendingTotal}
                      </span>
                    )}
                  </button>
                </Tooltip>
              );
            })}
          </nav>
        </div>

        <div className={s.railBottom}>
          <Tooltip content="快速跳转 (Ctrl+K)" relationship="label" positioning="after">
            <button
              type="button"
              className={s.railUtilBtn}
              onClick={() => setPaletteOpen(true)}
              data-testid="open-command-palette"
              aria-label="打开空间直达面板"
            >
              <Search16Regular />
            </button>
          </Tooltip>

          <div className={s.themeStack} role="group" aria-label="主题外观" data-testid="theme-switcher">
            <Tooltip content="外观跟随系统" relationship="label" positioning="after">
              <button
                type="button"
                className={mergeClasses(s.themeIconBtn, themeMode === 'system' && s.themeIconBtnActive)}
                aria-label="自动"
                aria-pressed={themeMode === 'system'}
                onClick={() => onThemeModeChange('system')}
              >
                <Desktop16Regular />
              </button>
            </Tooltip>
            <Tooltip content="浅色（纯白）" relationship="label" positioning="after">
              <button
                type="button"
                className={mergeClasses(s.themeIconBtn, themeMode === 'light' && s.themeIconBtnActive)}
                aria-label="浅色"
                aria-pressed={themeMode === 'light'}
                onClick={() => onThemeModeChange('light')}
              >
                <WeatherSunny16Regular />
              </button>
            </Tooltip>
            <Tooltip content="深色" relationship="label" positioning="after">
              <button
                type="button"
                className={mergeClasses(s.themeIconBtn, themeMode === 'dark' && s.themeIconBtnActive)}
                aria-label="深色"
                aria-pressed={themeMode === 'dark'}
                onClick={() => onThemeModeChange('dark')}
              >
                <WeatherMoon16Regular />
              </button>
            </Tooltip>
          </div>

          {isMock && DevToolbar && (
            <Suspense fallback={null}>
              <DevToolbar />
            </Suspense>
          )}
        </div>
      </aside>

      {/* 无障碍全视图标签索引（仅供读屏与直达，不渲染在视觉界面上且与可见标签零重复） */}
      <div className={s.srOnly} role="tablist" aria-label="全部子视图快捷索引">
        {hiddenIndexPages.map((p) => (
          <button
            key={p}
            type="button"
            role="tab"
            aria-selected={page === p}
            onClick={() => handleSelectPage(p)}
          >
            {p === 'cards' && pendingTotal > 0 ? `${PAGE_TITLES[p]} ${pendingTotal}` : PAGE_TITLES[p]}
          </button>
        ))}
      </div>

      {/* 右侧主画布列 */}
      <div className={s.workspaceCol}>
        {/* 单行安静刊头顶栏 */}
        <header className={s.topBar}>
          <div className={s.topLeft}>
            <span className={s.mastTitle}>{activeDomain.fullTitle}</span>
            <span className={s.mastSep} aria-hidden="true">
              ·
            </span>
            <span className={s.mastWhisper} data-testid="life-badge">
              闲思{overview ? ` · ${LIFE_LABELS[life]}` : ''}
            </span>
          </div>

          <div className={s.topRight}>
            {overview?.permission.integrity_locked && <span className={s.criticalCue}>完整性已锁定</span>}
            {overview && overview.breakers.length > 0 && <span className={s.criticalCue}>熔断中</span>}
            <EmergencyControl overview={overview} />
          </div>
        </header>

        {/* 页内水平分组标签（仅在多子页域显示，零抽屉一步切换） */}
        {activeDomain.pages.length > 1 && (
          <div className={s.subTabBar} data-testid="domain-subtabs">
            <TabList
              size="small"
              selectedValue={page}
              onTabSelect={(_, d) => handleSelectPage(d.value as PageName)}
              aria-label={`${activeDomain.fullTitle}子视图`}
            >
              {activeDomain.pages.map((p) => (
                <Tab key={p} value={p}>
                  <span className={s.subTabLabel}>
                    <span>{PAGE_TITLES[p]}</span>
                    {p === 'cards' && pendingTotal > 0 && <CounterBadge count={pendingTotal} size="small" color="danger" />}
                  </span>
                </Tab>
              ))}
            </TabList>
          </div>
        )}

        {/* 独立滚动主画布 */}
        <div className={s.scrollArea}>
          <main className={page === 'overview' ? s.mainBriefing : s.mainPage}>
            {notices.length > 0 && (
              <div className={s.notices} aria-live="polite">
                {notices.map((n) => (
                  <MessageBar key={n.id} intent={n.level}>
                    <MessageBarBody>
                      <UntrustedText text={n.text} />
                    </MessageBarBody>
                  </MessageBar>
                ))}
              </div>
            )}

            {page === 'overview' && (
              <OverviewPage
                overview={overview}
                error={error}
                onRetry={reload}
                onOpen={handleSelectPage}
                pendingCommand={pendingCommand}
                onPendingResolved={(id) =>
                  setPendingCommand((cur) => (cur && cur.commandId === id ? null : cur))
                }
                onQuickPrompt={handleQuickPrompt}
              />
            )}
            {page === 'workspace' && <WorkspacePage overview={overview} onOpen={handleSelectPage} />}
            {page === 'cards' && <CardsPage />}
            {page === 'deliverables' && <DeliverablesPanel />}
            {page === 'virtual_desktop' && <VirtualDesktopPanel overview={overview} />}
            {page === 'bilibili' && <BiliChannelPanel overview={overview} />}
            {page === 'qq' && <QqChannelPanel overview={overview} />}
            {page === 'skills' && <SkillsPanel />}
            {page === 'memory' && <MemoryPage />}
            {page === 'audit' && <AuditPage />}
            {page === 'journal' && <JournalPage />}
            {page === 'settings' && <SettingsPage overview={overview} />}
          </main>
        </div>

        {/* 底部轻量常驻指令条 */}
        <footer className={s.dockWrap}>
          <div className={s.dockInner}>
            <CommandBox
              coreUp={overview?.connections.core ?? false}
              activityMode={overview?.activity_mode}
              draftRequest={draftRequest}
              pendingCommand={pendingCommand}
              onCommandSubmitted={(text) =>
                setPendingCommand({
                  text,
                  sentAt: new Date().toISOString(),
                  commandId: null,
                  phase: 'sending',
                })
              }
              onCommandAccepted={(text, commandId) =>
                setPendingCommand({
                  text,
                  sentAt: new Date().toISOString(),
                  commandId,
                  phase: 'thinking',
                })
              }
              onCommandFailed={() => setPendingCommand(null)}
            />
          </div>
        </footer>
      </div>

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        onSelectPage={handleSelectPage}
        onSelectTheme={onThemeModeChange}
        onQuickPrompt={handleQuickPrompt}
      />
    </div>
  );
}
