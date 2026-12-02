import { FluentProvider, webLightTheme } from '@fluentui/react-components';
import { render } from '@testing-library/react';
import type { ReactElement } from 'react';
import type { Bridge } from '../bridge/client';
import { MockBridge, type MockOptions } from '../bridge/mock';
import { BridgeProvider } from '../bridge/react';
import type { Card } from '../bridge/contract';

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
