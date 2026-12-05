import { useCallback, useEffect, useMemo, useState } from 'react';
import { createDarkTheme, createLightTheme, type BrandVariants, type Theme } from '@fluentui/react-components';

const QUERY = '(prefers-color-scheme: dark)';
const STORAGE_KEY = 'xiansi.theme.mode';

export type ThemeMode = 'system' | 'light' | 'dark';

/**
 * 闲思控制台主题色阶：青松黛绿（Celadon Pine）强调色 + 纯白浅色画布 / 净炭深色画布。
 * 统一现代无衬线中英混排字体栈，严格保持 WCAG AA 对比度与 WebView2 离线 CSP。
 */
const xiansiBrand: BrandVariants = {
  10: '#071713',
  20: '#0D2A23',
  30: '#133C33',
  40: '#194D42',
  50: '#1F5C4E',
  60: '#276D5D',
  70: '#31806E',
  80: '#3D9380',
  90: '#51A491',
  100: '#68B4A3',
  110: '#83C4B5',
  120: '#A0D4C8',
  130: '#BDE3DA',
  140: '#D8F0EA',
  150: '#EDF7F5',
  160: '#F7FCFB',
};

const FONT_SANS =
  '"Segoe UI Variable Text", "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei UI", "Noto Sans SC", system-ui, -apple-system, sans-serif';
export const FONT_SERIF = FONT_SANS;
const FONT_MONO =
  '"Cascadia Mono", "Cascadia Code", "JetBrains Mono", "Consolas", ui-monospace, SFMono-Regular, Menlo, monospace';

export const xiansiLightTheme: Theme = {
  ...createLightTheme(xiansiBrand),
  fontFamilyBase: FONT_SANS,
  fontFamilyMonospace: FONT_MONO,
  colorBrandBackground: '#1F5C4E',
  colorBrandBackgroundHover: '#194D42',
  colorBrandBackgroundPressed: '#133C33',
  colorBrandForeground1: '#1F5C4E',
  colorBrandForeground2: '#194D42',
  colorBrandStroke1: '#1F5C4E',
  colorBrandStroke2: '#C8DDD7',
  colorBrandBackground2: '#EEF6F4',
  colorNeutralBackground1: '#FFFFFF',
  colorNeutralBackground2: '#F7F8FA',
  colorNeutralBackground3: '#EFF1F5',
  colorNeutralBackground4: '#E4E7EC',
  colorNeutralStroke1: '#D5D9E0',
  colorNeutralStroke2: '#E8EAEE',
  colorNeutralStroke3: '#F2F4F7',
  colorNeutralForeground1: '#111827',
  colorNeutralForeground2: '#4B5563',
  colorNeutralForeground3: '#8C95A6',
};

export const xiansiDarkTheme: Theme = {
  ...createDarkTheme(xiansiBrand),
  fontFamilyBase: FONT_SANS,
  fontFamilyMonospace: FONT_MONO,
  colorBrandBackground: '#2E7766',
  colorBrandBackgroundHover: '#388976',
  colorBrandBackgroundPressed: '#256153',
  colorBrandForeground1: '#6BB8A6',
  colorBrandForeground2: '#88C8B9',
  colorBrandStroke1: '#5CA694',
  colorBrandStroke2: '#28463E',
  colorBrandBackground2: '#1A2A26',
  colorNeutralBackground1: '#111214',
  colorNeutralBackground2: '#17191C',
  colorNeutralBackground3: '#202328',
  colorNeutralBackground4: '#2A2E35',
  colorNeutralStroke1: '#353A43',
  colorNeutralStroke2: '#262A31',
  colorNeutralStroke3: '#1D2026',
  colorNeutralForeground1: '#ECEFF4',
  colorNeutralForeground2: '#A3ACB9',
  colorNeutralForeground3: '#737C8C',
};

function isSystemDark(): boolean {
  return typeof window !== 'undefined' && typeof window.matchMedia === 'function' && window.matchMedia(QUERY).matches;
}

function readStoredMode(): ThemeMode {
  try {
    const v = typeof window !== 'undefined' ? window.localStorage?.getItem(STORAGE_KEY) : null;
    if (v === 'light' || v === 'dark' || v === 'system') return v;
  } catch {
    // 忽略受限存储环境
  }
  return 'system';
}

/** 跟随系统或用户手动选择深浅色（WebView2 会跟随 Windows 的「应用模式」）。 */
export function useSystemTheme(): {
  theme: Theme;
  dark: boolean;
  mode: ThemeMode;
  setMode: (next: ThemeMode) => void;
} {
  const [mode, setModeState] = useState<ThemeMode>(readStoredMode);
  const [sysDark, setSysDark] = useState(isSystemDark);

  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia(QUERY);
    const onChange = () => setSysDark(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);

  const setMode = useCallback((next: ThemeMode) => {
    setModeState(next);
    try {
      window.localStorage?.setItem(STORAGE_KEY, next);
    } catch {
      // 忽略存储不可用
    }
  }, []);

  const dark = mode === 'dark' ? true : mode === 'light' ? false : sysDark;
  const theme = useMemo(() => (dark ? xiansiDarkTheme : xiansiLightTheme), [dark]);

  useEffect(() => {
    if (typeof document !== 'undefined') {
      document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
    }
  }, [dark]);

  return { theme, dark, mode, setMode };
}
