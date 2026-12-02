import { useEffect, useState } from 'react';
import { webDarkTheme, webLightTheme, type Theme } from '@fluentui/react-components';

const QUERY = '(prefers-color-scheme: dark)';

function isDark(): boolean {
  return typeof window !== 'undefined' && typeof window.matchMedia === 'function' && window.matchMedia(QUERY).matches;
}

/** 跟随系统深浅色（WebView2 会跟随 Windows 的「应用模式」）。 */
export function useSystemTheme(): { theme: Theme; dark: boolean } {
  const [dark, setDark] = useState(isDark);
  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia(QUERY);
    const onChange = () => setDark(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);
  return { theme: dark ? webDarkTheme : webLightTheme, dark };
}
