import {
  CONTRACT_VERSION,
  EVENT_NAMES,
  MAX_MESSAGE_BYTES,
  REQUEST_TIMEOUT_MS,
  type BridgeErrorInfo,
  type BridgeRequest,
  type EventMap,
  type EventName,
  type MethodName,
  type MethodParams,
  type MethodResult,
} from './contract';

/** 控制台使用的桥接接口：真实实现（WebView2）和模拟实现都满足它。 */
export interface Bridge {
  readonly kind: 'webview2' | 'mock';
  call<M extends MethodName>(method: M, params: MethodParams<M>): Promise<MethodResult<M>>;
  on<E extends EventName>(event: E, handler: (data: EventMap[E]) => void): () => void;
}

export class BridgeError extends Error {
  readonly code: string;
  constructor(info: BridgeErrorInfo) {
    super(info.message ?? info.code);
    this.name = 'BridgeError';
    this.code = info.code;
  }
}

/** WebView2 注入的 `window.chrome.webview` 中我们用到的部分。 */
export interface WebViewLike {
  postMessage(message: unknown): void;
  addEventListener(type: 'message', listener: (e: { data: unknown }) => void): void;
  removeEventListener(type: 'message', listener: (e: { data: unknown }) => void): void;
}

declare global {
  interface Window {
    chrome?: { webview?: WebViewLike };
  }
}

type Pending = { resolve: (v: unknown) => void; reject: (e: unknown) => void; timer: ReturnType<typeof setTimeout> };

const eventNames: ReadonlySet<string> = new Set(EVENT_NAMES);

function isObject(x: unknown): x is Record<string, unknown> {
  return typeof x === 'object' && x !== null && !Array.isArray(x);
}

/**
 * 经 WebView2 消息与 Shell 通信。只接受结构正确的消息：版本不对、类型不对、id 对不上的一律丢弃
 * （网页里的其他脚本无法伪造 Shell 的消息——`chrome.webview` 的 message 事件只来自宿主——但仍做防御性检查）。
 */
export class WebViewBridge implements Bridge {
  readonly kind = 'webview2' as const;
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private readonly handlers = new Map<string, Set<(data: unknown) => void>>();
  private readonly listener = (e: { data: unknown }) => this.receive(e.data);

  constructor(
    private readonly webview: WebViewLike,
    private readonly timeoutMs: number = REQUEST_TIMEOUT_MS,
  ) {
    webview.addEventListener('message', this.listener);
  }

  dispose(): void {
    this.webview.removeEventListener('message', this.listener);
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new BridgeError({ code: 'internal_error', message: '桥接层已关闭' }));
    }
    this.pending.clear();
  }

  call<M extends MethodName>(method: M, params: MethodParams<M>): Promise<MethodResult<M>> {
    const id = this.nextId++;
    const req: BridgeRequest<M> = { v: CONTRACT_VERSION, kind: 'request', id, method, params };
    const size = new TextEncoder().encode(JSON.stringify(req)).length;
    if (size > MAX_MESSAGE_BYTES) {
      return Promise.reject(new BridgeError({ code: 'invalid_params', message: '请求过大' }));
    }
    return new Promise<MethodResult<M>>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new BridgeError({ code: 'timeout', message: `${method} 超时` }));
      }, this.timeoutMs);
      this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
      try {
        this.webview.postMessage(req);
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(new BridgeError({ code: 'internal_error', message: String(err) }));
      }
    });
  }

  on<E extends EventName>(event: E, handler: (data: EventMap[E]) => void): () => void {
    let set = this.handlers.get(event);
    if (!set) {
      set = new Set();
      this.handlers.set(event, set);
    }
    const h = handler as (data: unknown) => void;
    set.add(h);
    return () => set.delete(h);
  }

  private receive(raw: unknown): void {
    const msg = typeof raw === 'string' ? safeParse(raw) : raw;
    if (!isObject(msg) || msg.v !== CONTRACT_VERSION) {
      return;
    }
    if (msg.kind === 'response' && typeof msg.id === 'number') {
      const p = this.pending.get(msg.id);
      if (!p) {
        return;
      }
      this.pending.delete(msg.id);
      clearTimeout(p.timer);
      if (msg.ok === true) {
        p.resolve(msg.result);
      } else if (msg.ok === false && isObject(msg.error) && typeof msg.error.code === 'string') {
        p.reject(
          new BridgeError({
            code: msg.error.code,
            message: typeof msg.error.message === 'string' ? msg.error.message : undefined,
          }),
        );
      } else {
        p.reject(new BridgeError({ code: 'internal_error', message: '响应格式不正确' }));
      }
      return;
    }
    if (msg.kind === 'event' && typeof msg.event === 'string' && eventNames.has(msg.event)) {
      for (const h of this.handlers.get(msg.event) ?? []) {
        h(msg.data);
      }
    }
  }
}

function safeParse(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return undefined;
  }
}

/** 常见错误代码的中文说明（只用来补充说明，不代替后端给的原文）。 */
export const ERROR_LABELS: Readonly<Record<string, string>> = {
  guard_unavailable: 'Guard 未连接',
  core_unavailable: '大脑（Core）未连接',
  timeout: '请求超时',
  invalid_transition: '卡片状态已变化，这个操作不再适用',
  card_not_found: '卡片不存在',
  bad_confirmation_nonce: '确认码无效或已过期，请重新申请永久删除',
  emergency_stopped: '紧急停止中',
  integrity_locked: '完整性锁定中',
  fingerprint_mismatch: '文件已被改动，卡片作废',
  unknown_method: 'Shell 不认识这个方法',
  invalid_params: '参数不正确',
  invalid_args: '参数不正确',
  key_protect_failed: 'Key 加密保存失败',
  reviewer_not_configurable: '这个 Guard 不支持在线配置审查模型',
  audit_unavailable: '审计记录写不进去，配置没有改',
  requires_elevation: '需要在 Windows UAC 提权确认窗口中确认后才能执行',
  elevation_cancelled: '你已取消 Windows 提权确认，操作未执行',
  elevation_timeout: '提权确认已超时，请重新发起操作',
  elevation_failed: '无法拉起提权确认窗口（Xiansi.Confirm），请检查安装完整性',
  not_locked: '当前不处于完整性锁定状态',
  bili_risk_cooldown: '触发 B 站风控冷却，已暂停操作',
  bili_human_interval_throttled: 'B 站操作过于频繁，请稍后再试',
  bili_draft_not_prepared: '视频草稿尚未完成前置质检与 AI 声明留证',
  playwright_worker_not_configured: 'Playwright 平台浏览器执行脚本未配置',
  browser_not_found: '未检测到可用的系统浏览器（Edge / Chrome）',
  invalid_state: '当前状态不允许此操作',
  invalid_card_origin: '卡片类型不匹配，无法执行该操作',
  draft_id_mismatch: '草稿编号与审批卡片不一致',
};

/** 把桥接错误翻成给人看的中文。 */
export function describeError(err: unknown): string {
  if (err instanceof BridgeError) {
    const label = Object.hasOwn(ERROR_LABELS, err.code) ? ERROR_LABELS[err.code] : undefined;
    return label ? `${label}（${err.code}）` : `${err.message}（${err.code}）`;
  }
  return err instanceof Error ? err.message : String(err);
}

/** 后端拒绝时的原文：错误代码 + 后端给的说明（不翻译、不改写；说明按不可信文字显示）。 */
export interface RawError {
  code: string | null;
  message: string;
}

export function rawError(err: unknown): RawError {
  if (err instanceof BridgeError) return { code: err.code, message: err.message };
  return { code: null, message: err instanceof Error ? err.message : String(err) };
}
