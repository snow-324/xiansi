import { useEffect, useState } from 'react';

export const REASONING_AUTO_TRANSLATE_KEY = 'xiansi.reasoningAutoTranslate';
const PREFS_EVENT = 'xiansi:prefs-changed';

export function getReasoningAutoTranslate(): boolean {
  try {
    const raw = window.localStorage.getItem(REASONING_AUTO_TRANSLATE_KEY);
    if (raw === null) return true; // 默认开启
    return raw !== 'false' && raw !== '0';
  } catch {
    return true;
  }
}

export function setReasoningAutoTranslate(enabled: boolean): void {
  try {
    window.localStorage.setItem(REASONING_AUTO_TRANSLATE_KEY, enabled ? 'true' : 'false');
  } catch {
    // 忽略隐私模式 / 禁用存储环境下的写入失败
  }
  try {
    window.dispatchEvent(new CustomEvent(PREFS_EVENT, { detail: { key: REASONING_AUTO_TRANSLATE_KEY, value: enabled } }));
  } catch {
    // 忽略非浏览器环境
  }
}

export function useReasoningAutoTranslate(): [boolean, (enabled: boolean) => void] {
  const [enabled, setEnabled] = useState<boolean>(() => getReasoningAutoTranslate());

  useEffect(() => {
    const onChange = () => setEnabled(getReasoningAutoTranslate());
    window.addEventListener(PREFS_EVENT, onChange);
    window.addEventListener('storage', onChange);
    return () => {
      window.removeEventListener(PREFS_EVENT, onChange);
      window.removeEventListener('storage', onChange);
    };
  }, []);

  const update = (next: boolean) => {
    setEnabled(next);
    setReasoningAutoTranslate(next);
  };

  return [enabled, update];
}

/**
 * 判断文本是否已经以中文为主或不含需要翻译的外文字母（与 Core 侧策略保持一致）。
 */
export function isPredominantlyChinese(text: string): boolean {
  let cjk = 0;
  let nonCjkLetters = 0;
  for (const ch of text) {
    const cp = ch.codePointAt(0)!;
    if ((cp >= 0x4e00 && cp <= 0x9fff) || (cp >= 0x3400 && cp <= 0x4dbf)) {
      cjk += 1;
    } else if (/\p{L}/u.test(ch)) {
      nonCjkLetters += 1;
    }
  }
  if (nonCjkLetters === 0) return true;
  if (cjk === 0) return false;
  return cjk / (cjk + nonCjkLetters) >= 0.35;
}
