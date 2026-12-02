import { FluentProvider, webLightTheme } from '@fluentui/react-components';
import { render } from '@testing-library/react';
import type { ReactElement } from 'react';
import { BridgeError, type Bridge } from '../bridge/client';
import { MockBridge, type MockOptions } from '../bridge/mock';
import { BridgeProvider } from '../bridge/react';
import type { Card, MethodName } from '../bridge/contract';

export function renderWith(ui: ReactElement, bridge: Bridge = new MockBridge()) {
  const r = render(
    <FluentProvider theme={webLightTheme}>
      <BridgeProvider bridge={bridge}>{ui}</BridgeProvider>
    </FluentProvider>,
  );
  return { ...r, bridge };
}

export function mock(opts: MockOptions = {}): MockBridge {
  return new MockBridge(opts);
}

/**
 * 随机生成的假 Key（每次运行都不一样，不对应任何真实服务）。只用字母、数字和连字符，
 * `userEvent.type` 不会把它当成特殊按键。
 */
export function fakeKey(): string {
  const r = () => Math.random().toString(36).slice(2, 10);
  return `fake-${r()}${r()}-${Date.now().toString(36)}`;
}

/**
 * 包一层模拟桥接：指定的方法一律按后端拒绝处理（带给定的错误代码和说明），其余照常交给模拟桥接。
 * 调用照样记进 `b.calls`，测试可以断言发出了什么。
 */
export function rejecting(b: MockBridge, method: MethodName, code: string, message: string): Bridge {
  return {
    kind: 'mock',
    on: (event, handler) => b.on(event, handler),
    call: ((m: MethodName, params: unknown) => {
      if (m !== method) return b.call(m, params as never);
      b.calls.push({ method: m, params: structuredClone(params) });
      return Promise.reject(new BridgeError({ code, message }));
    }) as Bridge['call'],
  };
}

/** 某个方法的全部调用参数。 */
export function callsOf(b: MockBridge, method: string): unknown[] {
  return b.calls.filter((c) => c.method === method).map((c) => c.params);
}

export function baseCard(over: Partial<Card> & Pick<Card, 'card_id'>): Card {
  return {
    kind: 'delete',
    state: 'Pending',
    batch_id: 'B-1',
    original_path: 'C:\\Users\\u\\Downloads\\a.txt',
    current_path: 'C:\\Users\\u\\Downloads\\a.txt',
    location: 'InPlace',
    is_dir: false,
    reason: '理由',
    zone: 'Z2Managed',
    size: 10,
    last_write_utc: '2026-11-01T00:00:00Z',
    created_at: '2026-12-01T00:00:00Z',
    origin: 'card',
    ticket_id: null,
    note: null,
    last_error: null,
    reminder_due: false,
    superseded_by: null,
    display_warnings: [],
    ...over,
  };
}
