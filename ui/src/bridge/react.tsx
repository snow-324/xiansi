import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from 'react';
import type { Bridge } from './client';
import { describeError } from './client';
import type { EventMap, EventName, Overview } from './contract';

const BridgeContext = createContext<Bridge | null>(null);

export function BridgeProvider({ bridge, children }: { bridge: Bridge; children: ReactNode }) {
  return <BridgeContext.Provider value={bridge}>{children}</BridgeContext.Provider>;
}

export function useBridge(): Bridge {
  const b = useContext(BridgeContext);
  if (!b) throw new Error('BridgeProvider 缺失');
  return b;
}

/** 订阅 Shell 推送的事件。 */
export function useBridgeEvent<E extends EventName>(event: E, handler: (data: EventMap[E]) => void): void {
  const bridge = useBridge();
  const ref = useRef(handler);
  ref.current = handler;
  useEffect(() => bridge.on(event, (d) => ref.current(d)), [bridge, event]);
}

/** 总览快照：首次拉取，之后跟着 `overview.changed` 更新。 */
export function useOverview(): { overview: Overview | null; error: string | null; reload: () => void } {
  const bridge = useBridge();
  const [overview, setOverview] = useState<Overview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = useCallback(() => {
    bridge
      .call('overview.get', {})
      .then((o) => {
        setOverview(o);
        setError(null);
      })
      .catch((e: unknown) => setError(describeError(e)));
  }, [bridge]);
  useEffect(reload, [reload]);
  useBridgeEvent('overview.changed', (o) => {
    setOverview(o);
    setError(null);
  });
  return { overview, error, reload };
}

/** 每 `ms` 毫秒刷新一次的当前时间（倒计时用）。 */
export function useNow(ms = 1000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

/**
 * 包一层「调用 + 忙碌状态 + 错误文字」。`run` 返回调用结果；出错时返回 undefined，错误放在 `error` 里。
 */
export function useAction(): {
  busy: boolean;
  error: string | null;
  setError: (e: string | null) => void;
  run: <T>(fn: () => Promise<T>) => Promise<T | undefined>;
} {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const run = useCallback(async <T,>(fn: () => Promise<T>) => {
    setBusy(true);
    setError(null);
    try {
      return await fn();
    } catch (e) {
      setError(describeError(e));
      return undefined;
    } finally {
      setBusy(false);
    }
  }, []);
  return { busy, error, setError, run };
}
