import { makeStyles, mergeClasses, tokens } from '@fluentui/react-components';
import { Search16Regular } from '@fluentui/react-icons';
import { useEffect, useMemo, useRef, useState } from 'react';
import type { PageName } from '../App';
import type { ThemeMode } from '../theme';

export interface PaletteItem {
  id: string;
  group: string;
  label: string;
  hint: string;
  keywords: string;
  onSelect: () => void;
}

const useStyles = makeStyles({
  overlay: {
    position: 'fixed',
    inset: 0,
    zIndex: 60,
    backgroundColor: 'rgba(20, 19, 17, 0.42)',
    display: 'flex',
    alignItems: 'flex-start',
    justifyContent: 'center',
    paddingTop: '12vh',
    paddingLeft: '16px',
    paddingRight: '16px',
  },
  panel: {
    width: '100%',
    maxWidth: '520px',
    borderRadius: '12px',
    backgroundColor: tokens.colorNeutralBackground1,
    border: `1px solid ${tokens.colorNeutralStroke1}`,
    boxShadow: tokens.shadow28,
    overflow: 'hidden',
    display: 'flex',
    flexDirection: 'column',
  },
  searchRow: {
    display: 'flex',
    alignItems: 'center',
    gap: '10px',
    padding: '13px 16px',
    borderBottom: `1px solid ${tokens.colorNeutralStroke2}`,
    color: tokens.colorNeutralForeground3,
  },
  searchInput: {
    flexGrow: 1,
    border: 'none',
    outline: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground1,
    fontSize: tokens.fontSizeBase300,
    fontFamily: 'inherit',
  },
  escKey: {
    fontSize: '11px',
    fontFamily: tokens.fontFamilyMonospace,
    color: tokens.colorNeutralForeground3,
    padding: '2px 6px',
    borderRadius: '4px',
    border: `1px solid ${tokens.colorNeutralStroke2}`,
  },
  list: {
    maxHeight: '360px',
    overflowY: 'auto',
    padding: '6px',
    display: 'flex',
    flexDirection: 'column',
    gap: '2px',
  },
  item: {
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'space-between',
    gap: '12px',
    padding: '9px 12px',
    borderRadius: '8px',
    border: 'none',
    backgroundColor: 'transparent',
    color: tokens.colorNeutralForeground1,
    cursor: 'pointer',
    textAlign: 'left',
    fontFamily: 'inherit',
    width: '100%',
    transitionProperty: 'background-color',
    transitionDuration: '100ms',
  },
  itemActive: {
    backgroundColor: tokens.colorBrandBackground2,
  },
  itemMain: {
    display: 'flex',
    alignItems: 'baseline',
    gap: '8px',
    minWidth: 0,
  },
  itemLabel: {
    fontSize: tokens.fontSizeBase300,
    fontWeight: tokens.fontWeightMedium,
    whiteSpace: 'nowrap',
  },
  itemHint: {
    fontSize: tokens.fontSizeBase200,
    color: tokens.colorNeutralForeground3,
    overflow: 'hidden',
    textOverflow: 'ellipsis',
    whiteSpace: 'nowrap',
  },
  itemGroup: {
    fontSize: '11px',
    color: tokens.colorNeutralForeground3,
    whiteSpace: 'nowrap',
    flexShrink: 0,
  },
  empty: {
    padding: '24px 16px',
    textAlign: 'center',
    color: tokens.colorNeutralForeground3,
    fontSize: tokens.fontSizeBase200,
  },
});

const PAGE_ENTRIES: Array<{ page: PageName; label: string; hint: string; keywords: string }> = [
  { page: 'overview', label: '总览', hint: '生命体近况、待确认摘要与动态时间线', keywords: 'overview brief 简报 首页 总览' },
  { page: 'cards', label: '待确认卡片', hint: '审批越权动作与文件删除', keywords: 'cards 卡片 审批 确认 删除 事项' },
  { page: 'deliverables', label: '成果交付', hint: '校验指纹并交付自由区产物', keywords: 'deliverables 成果 交付 文件 事项' },
  { page: 'workspace', label: '工作视图', hint: '运行态、工具轨迹与进展', keywords: 'workspace 运行 工作 活动' },
  { page: 'virtual_desktop', label: '虚拟桌面', hint: '隔离界面操作画中画', keywords: 'vd virtual desktop 画面 画中画 活动' },
  { page: 'bilibili', label: 'B 站渠道', hint: 'B 站小号登录、风控冷却、公开人设与急停开关', keywords: 'bili bilibili B站 渠道 扫码 登录 公开人设 persona' },
  { page: 'qq', label: 'QQ 渠道', hint: 'QQ 协议端连接、白名单小群、一次性 Token 与防失控熔断', keywords: 'qq 渠道 onebot 协议端 好友申请 熔断 token' },
  { page: 'journal', label: '思考日志', hint: '完整认知周期与模型回复记录', keywords: 'journal 日志 思考 周期 活动' },
  { page: 'memory', label: '记忆管理', hint: '分层记忆检索与版本回滚', keywords: 'memory 记忆 回滚 污点 档案' },
  { page: 'skills', label: '技能管理', hint: '技能转正审批与变更账本', keywords: 'skills 技能 档案' },
  { page: 'audit', label: '审计日志', hint: '防篡改 MAC 链与权限裁决', keywords: 'audit 审计 链 档案' },
  { page: 'settings', label: '设置', hint: '模型接口、花费上限、安全与网络', keywords: 'settings 设置 模型 花费 代理' },
];

/**
 * 空间直达命令面板（Ctrl+K / Cmd+K）：快速跳转任意视图、切换纸色外观或填入快捷指令。
 */
export function CommandPalette({
  open,
  onClose,
  onSelectPage,
  onSelectTheme,
  onQuickPrompt,
}: {
  open: boolean;
  onClose: () => void;
  onSelectPage: (page: PageName) => void;
  onSelectTheme: (mode: ThemeMode) => void;
  onQuickPrompt: (text: string) => void;
}) {
  const s = useStyles();
  const [query, setQuery] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const allItems = useMemo<PaletteItem[]>(() => {
    const pages: PaletteItem[] = PAGE_ENTRIES.map((p) => ({
      id: `page:${p.page}`,
      group: '视图',
      label: p.label,
      hint: p.hint,
      keywords: p.keywords,
      onSelect: () => {
        onSelectPage(p.page);
        onClose();
      },
    }));
    const prompts: PaletteItem[] = [
      {
        id: 'prompt:disk',
        group: '快捷指令',
        label: '查看 D 盘可用空间',
        hint: '填入底部指令条并回到总览',
        keywords: 'disk 磁盘 空间',
        onSelect: () => {
          onSelectPage('overview');
          onQuickPrompt('查看 D 盘可用空间');
          onClose();
        },
      },
      {
        id: 'prompt:summary',
        group: '快捷指令',
        label: '总结最近的工作进展',
        hint: '填入底部指令条并回到总览',
        keywords: 'summary 总结 进展',
        onSelect: () => {
          onSelectPage('overview');
          onQuickPrompt('总结最近的工作进展');
          onClose();
        },
      },
    ];
    const themes: PaletteItem[] = [
      {
        id: 'theme:light',
        group: '外观',
        label: '切换到浅色（纯白）',
        hint: '通透纯白清爽界面',
        keywords: 'light 浅色 亮色 纯白 白色',
        onSelect: () => {
          onSelectTheme('light');
          onClose();
        },
      },
      {
        id: 'theme:dark',
        group: '外观',
        label: '切换到深色',
        hint: '净炭低眩光深色界面',
        keywords: 'dark 深色 暗色',
        onSelect: () => {
          onSelectTheme('dark');
          onClose();
        },
      },
      {
        id: 'theme:system',
        group: '外观',
        label: '外观跟随系统',
        hint: '自动同步 Windows 深浅色',
        keywords: 'system auto 自动 系统',
        onSelect: () => {
          onSelectTheme('system');
          onClose();
        },
      },
    ];
    return [...pages, ...prompts, ...themes];
  }, [onClose, onQuickPrompt, onSelectPage, onSelectTheme]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems;
    return allItems.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.hint.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q),
    );
  }, [allItems, query]);

  useEffect(() => {
    if (open) {
      setQuery('');
      setActiveIdx(0);
      setTimeout(() => inputRef.current?.focus(), 0);
    }
  }, [open]);

  useEffect(() => {
    setActiveIdx(0);
  }, [query]);

  if (!open) return null;

  return (
    <div
      className={s.overlay}
      role="dialog"
      aria-modal="true"
      aria-label="空间直达面板"
      data-testid="command-palette"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className={s.panel}>
        <div className={s.searchRow}>
          <Search16Regular />
          <input
            ref={inputRef}
            className={s.searchInput}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索视图、外观或快捷指令…"
            aria-label="搜索命令或页面"
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                e.preventDefault();
                onClose();
              } else if (e.key === 'ArrowDown') {
                e.preventDefault();
                setActiveIdx((i) => (filtered.length > 0 ? (i + 1) % filtered.length : 0));
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                setActiveIdx((i) => (filtered.length > 0 ? (i - 1 + filtered.length) % filtered.length : 0));
              } else if (e.key === 'Enter' && filtered[activeIdx]) {
                e.preventDefault();
                filtered[activeIdx].onSelect();
              }
            }}
          />
          <span className={s.escKey}>ESC</span>
        </div>

        <div className={s.list}>
          {filtered.length === 0 ? (
            <div className={s.empty}>没有匹配的视图或操作</div>
          ) : (
            filtered.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                className={mergeClasses(s.item, idx === activeIdx && s.itemActive)}
                onMouseEnter={() => setActiveIdx(idx)}
                onClick={item.onSelect}
              >
                <span className={s.itemMain}>
                  <span className={s.itemLabel}>{item.label}</span>
                  <span className={s.itemHint}>{item.hint}</span>
                </span>
                <span className={s.itemGroup}>{item.group}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
