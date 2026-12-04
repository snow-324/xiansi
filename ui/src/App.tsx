import { lazy, Suspense, useState } from 'react';
import {
  Badge,
  CounterBadge,
  FluentProvider,
  makeStyles,
  MessageBar,
  MessageBarBody,
  MessageBarTitle,
  Tab,
  TabList,
  Text,
  tokens,
} from '@fluentui/react-components';
import type { Bridge } from './bridge/client';
import type { Overview } from './bridge/contract';
import { BridgeProvider, useBridgeEvent, useOverview } from './bridge/react';
import { LIFE_LABELS } from './format';
import { useSystemTheme } from './theme';
import { EmergencyControl } from './components/EmergencyControl';
import { CommandBox } from './components/CommandBox';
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
import { UntrustedText } from './text/UntrustedText';

const useStyles = makeStyles({
  root: {
    minHeight: '100vh',
    display: 'flex',
    flexDirection: 'column',
    backgroundColor: tokens.colorNeutralBackground2,
    color: tokens.colorNeutralForeground1,
  },
  header: {
    position: 'sticky',
    top: 0,
    zIndex: 10,
    display: 'flex',
    alignItems: 'center',
    flexWrap: 'wrap',
    gap: tokens.spacingHorizontalM,
    padding: `${tokens.spacingVerticalS} ${tokens.spacingHorizontalL}`,
    backgroundColor: tokens.colorNeutralBackground1,
    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  brand: { fontWeight: tokens.fontWeightSemibold, fontSize: tokens.fontSizeBase400 },
  spacer: { flexGrow: 1 },
  nav: { padding: `0 ${tokens.spacingHorizontalL}`, backgroundColor: tokens.colorNeutralBackground1 },
  main: {
    flexGrow: 1,
    padding: tokens.spacingHorizontalL,
    display: 'flex',
    flexDirection: 'column',
    gap: tokens.spacingVerticalM,
    maxWidth: '1100px',
    width: '100%',
    boxSizing: 'border-box',
    margin: '0 auto',
  },
  footer: {
    position: 'sticky',
    bottom: 0,
    backgroundColor: tokens.colorNeutralBackground1,
    borderTop: `1px solid ${tokens.colorNeutralStroke2}`,
    padding: `${tokens.spacingVerticalS} ${tokens.spacingHorizontalL}`,
  },
  notices: { display: 'flex', flexDirection: 'column', gap: tokens.spacingVerticalXS },
});

/** 模拟场景工具条：只在 `npm run dev` 里存在，产物里这一行会被整个删掉。 */
const DevToolbar = import.meta.env.DEV || import.meta.env.VITE_XIANSI_DEMO === '1' ? lazy(() => import('./components/DevToolbar')) : null;

export type PageName =
  | 'overview'
  | 'workspace'
  | 'cards'
  | 'deliverables'
  | 'virtual_desktop'
  | 'skills'
  | 'memory'
  | 'audit'
  | 'journal'
  | 'settings';

export function App({ bridge }: { bridge: Bridge | null }) {
  const { theme } = useSystemTheme();
  return (
    <FluentProvider theme={theme}>
      {bridge ? (
        <BridgeProvider bridge={bridge}>
          <Shell />
        </BridgeProvider>
      ) : (
        <NoShell />
      )}
    </FluentProvider>
  );
}

function NoShell() {
  return (
    <div style={{ padding: 32 }}>
      <MessageBar intent="warning">
        <MessageBarBody>
          <MessageBarTitle>没有连接到闲思</MessageBarTitle>
          这个控制台只能在闲思的窗口里使用。请从托盘图标的「打开控制台」进入。
        </MessageBarBody>
      </MessageBar>
    </div>
  );
}

interface NoticeItem {
  id: number;
  text: string;
  level: 'info' | 'warning' | 'error';
}

function Shell() {
  const s = useStyles();
  const { overview, error } = useOverview();
  const [page, setPage] = useState<PageName>('overview');
  const [notices, setNotices] = useState<NoticeItem[]>([]);
  useBridgeEvent('notice', (n) => setNotices((xs) => [...xs.slice(-4), { id: Date.now() + Math.random(), ...n }]));

  const pendingTotal = overview ? overview.pending.delete + overview.pending.escalation : 0;

  return (
    <div className={s.root}>
      <header className={s.header}>
        <span className={s.brand}>闲思</span>
        {overview && <HeaderBadges o={overview} />}
        <span className={s.spacer} />
        <EmergencyControl overview={overview} />
      </header>
      {DevToolbar && (
        <Suspense fallback={null}>
          <DevToolbar />
        </Suspense>
      )}
      <nav className={s.nav}>
        <TabList selectedValue={page} onTabSelect={(_, d) => setPage(d.value as PageName)} aria-label="控制台页面">
          <Tab value="overview">总览</Tab>
          <Tab value="workspace">工作视图</Tab>
          <Tab value="cards">
            待确认卡片{' '}
            {pendingTotal > 0 && <CounterBadge count={pendingTotal} size="small" color="danger" aria-label={`${pendingTotal} 张待确认`} />}
          </Tab>
          <Tab value="deliverables">成果交付</Tab>
          <Tab value="virtual_desktop">虚拟桌面</Tab>
          <Tab value="skills">技能管理</Tab>
          <Tab value="memory">记忆管理</Tab>
          <Tab value="audit">审计日志</Tab>
          <Tab value="journal">思考日志</Tab>
          <Tab value="settings">设置</Tab>
        </TabList>
      </nav>
      <main className={s.main}>
        <div className={s.notices}>
          {error && (
            <MessageBar intent="error">
              <MessageBarBody>读取状态失败：{error}</MessageBarBody>
            </MessageBar>
          )}
          {overview && !overview.connections.guard && (
            <MessageBar intent="error">
              <MessageBarBody>
                <MessageBarTitle>Guard 未连接</MessageBarTitle>卡片、权限模式和审批暂时不可用。紧急停止仍会通知大脑。
              </MessageBarBody>
            </MessageBar>
          )}
          {overview?.connections.security_alert && (
            <MessageBar intent="error">
              <MessageBarBody>
                <MessageBarTitle>安全警告</MessageBarTitle>
                <UntrustedText text={overview.connections.security_alert} />
              </MessageBarBody>
            </MessageBar>
          )}
          {notices.map((n) => (
            <MessageBar key={n.id} intent={n.level === 'error' ? 'error' : n.level === 'warning' ? 'warning' : 'info'}>
              <MessageBarBody>
                <UntrustedText text={n.text} />
              </MessageBarBody>
            </MessageBar>
          ))}
        </div>
        {page === 'overview' && <OverviewPage overview={overview} onOpen={setPage} />}
        {page === 'workspace' && <WorkspacePage overview={overview} onOpen={setPage} />}
        {page === 'cards' && <CardsPage />}
        {page === 'deliverables' && <DeliverablesPanel />}
        {page === 'virtual_desktop' && <VirtualDesktopPanel overview={overview} />}
        {page === 'skills' && <SkillsPanel />}
        {page === 'memory' && <MemoryPage />}
        {page === 'audit' && <AuditPage />}
        {page === 'journal' && <JournalPage />}
        {page === 'settings' && <SettingsPage overview={overview} />}
      </main>
      <footer className={s.footer}>
        <CommandBox overview={overview} />
      </footer>
    </div>
  );
}

function HeaderBadges({ o }: { o: Overview }) {
  const life = o.life.state;
  const lifeColor = life === 'safe_mode' ? 'danger' : life === 'awake' ? 'success' : life === 'paused' ? 'warning' : 'informative';
  return (
    <>
      <Badge appearance="tint" color={lifeColor} data-testid="life-badge">
        {LIFE_LABELS[life]}
      </Badge>
      <Badge appearance={o.permission.mode === 'FullAccess' ? 'filled' : 'tint'} color={o.permission.mode === 'FullAccess' ? 'warning' : 'brand'}>
        {o.permission.mode === 'FullAccess' ? '全权限' : '沙箱'}
      </Badge>
      {o.permission.integrity_locked && (
        <Badge appearance="filled" color="danger">
          完整性锁定
        </Badge>
      )}
      {o.breakers.length > 0 && (
        <Badge appearance="filled" color="danger">
          熔断
        </Badge>
      )}
      {o.spend.capped.length > 0 && (
        <Badge appearance="tint" color="warning">
          花费触顶
        </Badge>
      )}
      <Text size={200}>{o.connections.guard ? '' : 'Guard 未连接'}</Text>
    </>
  );
}
