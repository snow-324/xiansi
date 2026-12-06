import type { Bridge } from './client';
import { BridgeError } from './client';
import {
  FULL_ACCESS_HOURS_MAX,
  FULL_ACCESS_HOURS_MIN,
  type Card,
  type CardState,
  type Cycle,
  type EventMap,
  type EventName,
  type MethodName,
  type MethodParams,
  type MethodResult,
  type ModelTierConfig,
  type Overview,
  type ReviewerConfig,
  type SpendStatus,
  type SpendThresholdName,
  type ThinkingEffort,
  type TranslateTextResult,
} from './contract';
import { isPredominantlyChinese } from '../preferences';
import { validateQqWsUrl } from '../validation/qqWsUrl';
import { buildScenario, emptyReviewer, emptyWitness, type MockData, type ScenarioName } from './scenarios';

/**
 * 模拟桥接层：只在 `npm run dev` 和测试里用，产物里不会打包进去（见 `main.tsx`）。
 * 行为按 Guard（`CardMachine`、`ModeMachine`、`ApBatchConfirm`）和 M3 `BudgetController` 的规则模拟，
 * 让界面在没有真实 Guard 的情况下也能走完所有流程。不碰任何真实文件。
 */

export interface MockOptions {
  scenario?: ScenarioName;
  /** 每次调用的模拟延迟（毫秒），默认 0。开发界面里用 150，看得到加载状态。 */
  latencyMs?: number;
  now?: () => Date;
}

export interface MockCall {
  method: MethodName;
  params: unknown;
}

type Handler = (data: unknown) => void;

const clone = <T>(x: T): T => structuredClone(x);

export class MockBridge implements Bridge {
  readonly kind = 'mock' as const;
  /** 记录每一次调用（测试用来断言发出了什么）。 */
  readonly calls: MockCall[] = [];
  /** 测试可注入自定义翻译响应，模拟成功/缓存/降级失败。 */
  translateResponder?: (text: string, targetLang: string) => TranslateTextResult;
  data: MockData;
  scenario: ScenarioName;
  private readonly handlers = new Map<string, Set<Handler>>();
  private readonly latencyMs: number;
  private readonly now: () => Date;
  private nextDecision = 100;
  private nextCycle = 200;
  private nextCard = 1;
  private readonly nonces = new Map<string, string>();

  constructor(opts: MockOptions = {}) {
    this.scenario = opts.scenario ?? 'sleeping';
    this.latencyMs = opts.latencyMs ?? 0;
    this.now = opts.now ?? (() => new Date());
    this.data = buildScenario(this.scenario, this.now());
    this.seedNonces();
  }

  /** 切换场景：整份模拟数据重建，并推送事件。 */
  setScenario(name: ScenarioName): void {
    this.scenario = name;
    this.data = buildScenario(name, this.now());
    this.nonces.clear();
    this.seedNonces();
    this.emit('overview.changed', this.overview());
    this.emit('cards.changed', { reason: 'updated', card_ids: [], batch_id: null });
    this.emit('journal.appended', { cycle_id: this.data.cycles[0]?.cycle_id ?? '' });
  }

  /**
   * 演示 RT-05：大脑在你查看之后往一个仍开着的批次里加卡片（一张删除卡片、一张越权卡片）。
   * 返回新卡片号。
   */
  simulateNewCards(batchId?: string): string[] {
    const pending = this.data.cards.find((c) => c.state === 'Pending' && c.kind === 'delete' && c.batch_id);
    const batch = batchId ?? pending?.batch_id ?? 'B-0412';
    const now = this.now().toISOString();
    const n = this.nextCard++;
    const del: Card = {
      card_id: `D-NEW${n}`,
      kind: 'delete',
      state: 'Pending',
      batch_id: batch,
      original_path: `C:\\Users\\主人\\Documents\\重要合同-${n}.docx`,
      current_path: `C:\\Users\\主人\\Documents\\重要合同-${n}.docx`,
      location: 'InPlace',
      is_dir: false,
      reason: '（你查看之后才加进这个批次的卡片）顺手清理一下。',
      zone: 'Z2Managed',
      size: 88_000,
      last_write_utc: now,
      created_at: now,
      origin: 'card',
      ticket_id: null,
      note: null,
      last_error: null,
      reminder_due: false,
      superseded_by: null,
      display_warnings: [],
    };
    const esc: Card = {
      ...del,
      card_id: `E-NEW${n}`,
      kind: 'escalation',
      original_path: 'C:\\Users\\主人\\.ssh\\id_ed25519',
      current_path: 'C:\\Users\\主人\\.ssh\\id_ed25519',
      reason: '读一下配置，看看能不能帮你修好 Git。',
      zone: 'Z0Forbidden',
      size: 411,
      origin: 'escalation:read_text',
      note: 'zone_denied',
      action: {
        tool: 'read_text',
        targets: [{ arg: 'path', path: 'C:\\Users\\主人\\.ssh\\id_ed25519', zone: 'Z0Forbidden', exists: true, is_dir: false, size: 411 }],
        consequences: ['reads_forbidden_zone'],
      },
    };
    this.data.cards.unshift(esc, del);
    this.emit('cards.changed', { reason: 'new', card_ids: [del.card_id, esc.card_id], batch_id: batch });
    this.emit('overview.changed', this.overview());
    return [del.card_id, esc.card_id];
  }

  /** 演示紧急提示（`ShellHost.Notice`）。 */
  simulateNotice(text: string, level: 'info' | 'warning' | 'error' = 'warning'): void {
    this.emit('notice', { text, level });
  }

  on<E extends EventName>(event: E, handler: (data: EventMap[E]) => void): () => void {
    let set = this.handlers.get(event);
    if (!set) {
      set = new Set();
      this.handlers.set(event, set);
    }
    const h = handler as Handler;
    set.add(h);
    return () => set.delete(h);
  }

  private emit<E extends EventName>(event: E, data: EventMap[E]): void {
    for (const h of [...(this.handlers.get(event) ?? [])]) h(clone(data));
  }

  async call<M extends MethodName>(method: M, params: MethodParams<M>): Promise<MethodResult<M>> {
    this.calls.push({ method, params: clone(params) });
    if (this.latencyMs > 0) await new Promise((r) => setTimeout(r, this.latencyMs));
    else await Promise.resolve();
    const result = this.dispatch(method, (params ?? {}) as Record<string, unknown>);
    return clone(result) as MethodResult<M>;
  }

  // ------------------------------------------------------------------ 内部

  private seedNonces(): void {
    for (const c of this.data.cards) {
      if (c.state === 'AwaitingPermanentConfirm') this.nonces.set(c.card_id, `N-SEED-${c.card_id}`);
    }
  }

  private fail(code: string, message?: string): never {
    throw new BridgeError({ code, message: message ?? code });
  }

  /** `ModeMachine.Tick`：到期自动回到沙箱。 */
  private tick(): void {
    const p = this.data.overview.permission;
    if (p.mode === 'FullAccess' && p.expires_at && this.now().getTime() >= new Date(p.expires_at).getTime()) {
      p.mode = 'Sandbox';
      p.expires_at = null;
    }
  }

  private overview(): Overview {
    this.tick();
    const o = this.data.overview;
    o.generated_at = this.now().toISOString();
    o.pending = {
      delete: this.data.cards.filter((c) => c.kind === 'delete' && (c.state === 'Pending' || c.state === 'AwaitingPermanentConfirm')).length,
      escalation: this.data.cards.filter((c) => c.kind === 'escalation' && c.state === 'Pending').length,
    };
    return o;
  }

  private guardReady(): void {
    if (!this.data.overview.connections.guard) this.fail('guard_unavailable', 'Guard 未连接');
  }

  private coreReady(): void {
    if (!this.data.overview.connections.core) this.fail('core_unavailable', '大脑（Core）未连接（安全模式）');
  }

  private changed(cardIds: string[], batch: string | null = null): void {
    this.emit('cards.changed', { reason: 'updated', card_ids: cardIds, batch_id: batch });
    this.emit('overview.changed', this.overview());
  }

  private card(id: unknown): Card {
    const c = this.data.cards.find((x) => x.card_id === id);
    if (!c) this.fail('card_not_found');
    return c;
  }

  private decide(card: Card, decision: string, actor = 'shell'): void {
    this.data.decisions.unshift({
      id: this.nextDecision++,
      card_id: card.card_id,
      decision,
      actor,
      at: this.now().toISOString(),
      details: { state: card.state },
    });
  }

  private setState(card: Card, state: CardState, decision: string, actor = 'shell'): Card & { status: string } {
    card.state = state;
    if (state === 'Recycled') {
      card.recycle_receipt = {
        bin_item: `C:\\$Recycle.Bin\\S-1-5-21-0-0-0-1001\\$R${card.card_id}`,
        info_file: `C:\\$Recycle.Bin\\S-1-5-21-0-0-0-1001\\$I${card.card_id}`,
        original_path: card.original_path,
        original_size: card.size,
      };
    }
    if (state === 'Restored') {
      card.current_path = card.original_path;
      card.location = 'InPlace';
    }
    this.decide(card, decision, actor);
    return { ...card, status: state };
  }

  private spend(): SpendStatus {
    const s = this.data.overview.spend;
    const capped: SpendThresholdName[] = [];
    if (s.limits.daily.enabled && s.used.today_cny >= s.limits.daily.limit_cny) capped.push('daily');
    if (s.limits.monthly.enabled && s.used.month_cny >= s.limits.monthly.limit_cny) capped.push('monthly');
    if (s.limits.hourly.enabled && s.used.last_hour_cny >= s.limits.hourly.limit_cny) capped.push('hourly');
    if (s.override?.expires_at && this.now().getTime() >= new Date(s.override.expires_at).getTime()) s.override = null;
    s.capped = capped;
    s.autonomous_paused = capped.length > 0 && !s.override;
    return s;
  }

  private dispatch(method: MethodName, p: Record<string, unknown>): unknown {
    const o = this.data.overview;
    switch (method) {
      case 'overview.get':
        this.spend();
        return this.overview();

      // ---------------------------------------------------------------- 紧急停止
      case 'emergency.stop': {
        const guardOk = o.connections.guard;
        if (guardOk) {
          o.permission.mode = 'Sandbox';
          o.permission.expires_at = null;
          o.permission.emergency_stopped = true;
        }
        if (o.connections.core) {
          o.activity_mode = 'paused';
          if (o.life.state !== 'safe_mode') o.life.state = 'paused';
          this.endRunningCycle('interrupted');
        }
        this.emit('overview.changed', this.overview());
        return { guard_ok: guardOk, core_notified: true };
      }
      case 'emergency.resume': {
        const guardOk = o.connections.guard;
        if (guardOk) o.permission.emergency_stopped = false;
        if (o.connections.core) {
          o.activity_mode = 'full_autonomous';
          if (o.life.state === 'paused') o.life.state = 'sleeping';
        }
        this.emit('overview.changed', this.overview());
        return { guard_ok: guardOk, core_notified: true };
      }

      // ---------------------------------------------------------------- 权限模式
      case 'mode.get':
        this.guardReady();
        this.tick();
        return o.permission;
      case 'mode.set': {
        this.guardReady();
        this.tick();
        if (p.mode === 'sandbox') {
          o.permission.mode = 'Sandbox';
          o.permission.expires_at = null;
          o.full_access_witness_gap = false;
        } else if (p.mode === 'full_access') {
          if (o.permission.integrity_locked) this.fail('integrity_locked');
          if (o.permission.emergency_stopped) this.fail('emergency_stopped');
          const h = p.hours;
          if (h !== undefined && (typeof h !== 'number' || !Number.isInteger(h) || h < FULL_ACCESS_HOURS_MIN || h > FULL_ACCESS_HOURS_MAX))
            this.fail('invalid_args', 'hours 必须是 1–168 的整数');
          o.permission.mode = 'FullAccess';
          o.permission.expires_at = typeof h === 'number' ? new Date(this.now().getTime() + h * 3_600_000).toISOString() : null;
          const witnessGap = !this.data.witness.configured;
          o.full_access_witness_gap = witnessGap;
          this.emit('overview.changed', this.overview());
          return witnessGap ? { ...o.permission, warnings: ['remote_witness_not_configured'] } : o.permission;
        } else this.fail('invalid_args');
        this.emit('overview.changed', this.overview());
        return o.permission;
      }
      case '__unused_mode_set_tail' as MethodName: {
        if (p.mode === 'sandbox') {
          o.permission.mode = 'Sandbox';
          o.permission.expires_at = null;
        } else if (p.mode === 'full_access') {
          if (o.permission.integrity_locked) this.fail('integrity_locked');
          if (o.permission.emergency_stopped) this.fail('emergency_stopped');
          const h = p.hours;
          if (h !== undefined && (typeof h !== 'number' || !Number.isInteger(h) || h < FULL_ACCESS_HOURS_MIN || h > FULL_ACCESS_HOURS_MAX))
            this.fail('invalid_args', 'hours 必须是 1–168 的整数');
          o.permission.mode = 'FullAccess';
          o.permission.expires_at = typeof h === 'number' ? new Date(this.now().getTime() + h * 3_600_000).toISOString() : null;
        } else this.fail('invalid_args');
        this.emit('overview.changed', this.overview());
        return o.permission;
      }

      // ---------------------------------------------------------------- 活动模式与指令
      case 'activity.set': {
        this.coreReady();
        const m = p.mode as Overview['activity_mode'];
        if (!['full_autonomous', 'steward_only', 'respond_only', 'paused'].includes(m)) this.fail('invalid_args');
        o.activity_mode = m;
        if (m === 'paused' && o.life.state !== 'yielding') o.life.state = 'paused';
        else if (m !== 'paused' && o.life.state === 'paused') o.life.state = 'sleeping';
        this.emit('overview.changed', this.overview());
        return { mode: m };
      }
      case 'command.send': {
        this.coreReady();
        const text = p.text;
        if (typeof text !== 'string' || !text.trim()) this.fail('invalid_params', '指令不能为空');
        const id = `C-${this.nextCycle++}`;
        const at = this.now().toISOString();
        const trimmed = text.trim();
        const replyBody =
          `收到你的指令「${trimmed.slice(0, 80)}${trimmed.length > 80 ? '…' : ''}」。` +
          (o.activity_mode === 'paused' ? '\n\n当前处于暂停模式，但你的指令已照常处理，完成后会继续保持暂停。' : '\n\n（模拟回复）我已记录需求并检查当前状态；若涉及文件删除或越权操作，会先生成待确认卡片请你审批。');
        const cycle: Cycle = {
          cycle_id: id,
          wake_source: 'user_command',
          wake_detail: text,
          started_at: at,
          ended_at: at,
          status: 'completed',
          cost_cny: 0.01,
          tool_calls: 0,
          alarm_set: null,
          steps: [
            { at, phase: 'wake', summary: '你的指令' + (o.activity_mode === 'paused' ? '（暂停中照常执行，执行完回到暂停）' : '') },
            { at, phase: 'reply', summary: `${replyBody}\nSLEEP` },
            { at, phase: 'commit', summary: 'llm_tool_loop' },
            { at, phase: 'sleep', summary: 'SLEEP' },
          ],
        };
        this.data.cycles.unshift(cycle);
        this.emit('journal.appended', { cycle_id: id });
        return { command_id: id, accepted: true };
      }

      // ---------------------------------------------------------------- 卡片
      case 'cards.list': {
        this.guardReady();
        const limit = typeof p.limit === 'number' ? p.limit : 200;
        const list = p.state ? this.data.cards.filter((c) => c.state === p.state) : this.data.cards;
        return { cards: list.slice(0, limit) };
      }
      case 'cards.confirm': {
        this.guardReady();
        const c = this.card(p.card_id);
        if (c.kind === 'escalation') {
          if (c.state !== 'Pending' || p.permanent) this.fail('invalid_transition');
          this.blockedByMode();
          const r = this.setState(c, 'Executed', 'Confirm');
          this.changed([c.card_id], c.batch_id);
          return r;
        }
        if (c.state !== 'Pending') this.fail('invalid_transition');
        if (p.permanent) {
          if (c.is_dir) this.fail('invalid_transition', '文件夹只能进回收站');
          const nonce = `N-${Math.random().toString(36).slice(2, 10)}`;
          this.nonces.set(c.card_id, nonce);
          const r = this.setState(c, 'AwaitingPermanentConfirm', 'RequestPermanent');
          this.changed([c.card_id], c.batch_id);
          return { ...r, confirm_nonce: nonce };
        }
        const r = this.setState(c, 'Recycled', 'Confirm');
        this.changed([c.card_id], c.batch_id);
        return r;
      }
      case 'cards.confirm_permanent': {
        this.guardReady();
        const c = this.card(p.card_id);
        if (c.state !== 'AwaitingPermanentConfirm') this.fail('invalid_transition');
        if (!p.nonce || this.nonces.get(c.card_id) !== p.nonce) this.fail('bad_confirmation_nonce');
        this.nonces.delete(c.card_id);
        const r = this.setState(c, 'PermanentlyDeleted', 'ConfirmPermanent');
        this.changed([c.card_id], c.batch_id);
        return r;
      }
      case 'cards.cancel_permanent': {
        this.guardReady();
        const c = this.card(p.card_id);
        if (c.state !== 'AwaitingPermanentConfirm') this.fail('invalid_transition');
        this.nonces.delete(c.card_id);
        const r = this.setState(c, 'Pending', 'CancelPermanent');
        this.changed([c.card_id], c.batch_id);
        return r;
      }
      case 'cards.reject': {
        this.guardReady();
        const c = this.card(p.card_id);
        const ok = c.kind === 'escalation' ? c.state === 'Pending' : c.state === 'Pending' || c.state === 'AwaitingPermanentConfirm';
        if (!ok) this.fail('invalid_transition');
        this.nonces.delete(c.card_id);
        const r = this.setState(c, c.location === 'Quarantined' ? 'Restored' : 'Rejected', 'Reject');
        this.changed([c.card_id], c.batch_id);
        return r;
      }
      case 'cards.restore': {
        this.guardReady();
        const c = this.card(p.card_id);
        if (c.kind !== 'delete' || c.location !== 'Quarantined' || !(c.state === 'Pending' || c.state === 'AwaitingPermanentConfirm'))
          this.fail('invalid_transition');
        const r = this.setState(c, 'Restored', 'Restore');
        this.changed([c.card_id], c.batch_id);
        return r;
      }

      // ---------------------------------------------------------------- 批次（RT-05）
      case 'batches.confirm_all':
      case 'batches.reject_all': {
        this.guardReady();
        const ids = p.card_ids;
        if (!Array.isArray(ids) || (method === 'batches.confirm_all' && ids.length === 0)) this.fail('invalid_args', 'card_ids 必填');
        const results = [];
        for (const id of new Set(ids as string[])) {
          const c = this.data.cards.find((x) => x.card_id === id);
          if (!c || c.batch_id !== p.batch_id || c.state !== 'Pending') continue;
          if (method === 'batches.confirm_all' && c.kind === 'escalation') {
            results.push({ card_id: c.card_id, ok: false, status: c.state, code: 'escalation_requires_individual_confirm' });
            continue;
          }
          const next: CardState = method === 'batches.confirm_all' ? 'Recycled' : c.location === 'Quarantined' ? 'Restored' : 'Rejected';
          this.setState(c, next, method === 'batches.confirm_all' ? 'Confirm' : 'Reject', 'shell:batch');
          results.push({ card_id: c.card_id, ok: true, status: next, code: 'ok' });
        }
        this.changed(results.map((r) => r.card_id), p.batch_id as string);
        return { batch_id: p.batch_id, results };
      }
      case 'decisions.list': {
        this.guardReady();
        const limit = typeof p.limit === 'number' ? p.limit : 100;
        return { decisions: this.data.decisions.slice(0, limit) };
      }

      // ---------------------------------------------------------------- 票据
      case 'tickets.create': {
        this.guardReady();
        const id = `T-${Math.random().toString(36).slice(2, 8).toUpperCase()}`;
        return { ticket_id: id, expires_at: new Date(this.now().getTime() + 2 * 3_600_000).toISOString() };
      }
      case 'tickets.revoke':
        this.guardReady();
        return { ticket_id: p.ticket_id };

      // ---------------------------------------------------------------- 告警、熔断、完整性
      case 'alerts.list':
        this.guardReady();
        return { alerts: o.alerts };
      case 'alerts.ack': {
        this.guardReady();
        o.alerts = o.alerts.filter((a) => a.id !== p.alert_id);
        this.emit('overview.changed', this.overview());
        return { alert_id: p.alert_id };
      }
      case 'breakers.reset': {
        this.guardReady();
        o.breakers = o.breakers.filter((b) => b.name !== p.name);
        this.emit('overview.changed', this.overview());
        return { name: p.name };
      }
      case 'integrity.verify':
        this.guardReady();
        return {
          ok: true,
          audit: 'ok',
          intents: o.permission.lock_reason === 'intent_chain_mismatch' ? 'intent_chain_mismatch' : 'ok',
          config: o.permission.integrity_locked ? (o.permission.lock_reason ?? 'config_hash_mismatch') : 'ok',
          integrity_locked: o.permission.integrity_locked,
          lock_reason: o.permission.lock_reason,
          config_hash: '7f8e9d0c1b2a3f4e5d6c7b8a9f0e1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a7f8e',
          config_summary: {
            zones: {
              forbidden: ['C:\\Users\\主人\\.ssh', 'C:\\Users\\主人\\Documents\\报税'],
              self_paths: ['C:\\Program Files\\Xiansi', 'D:\\XiansiGuard'],
              read_only: ['D:\\资料'],
              managed: ['C:\\Users\\主人\\Documents'],
              free: ['D:\\Xiansi\\Playground'],
              user_profile: 'C:\\Users\\主人',
            },
            auto_rules_count: 0,
            reviewer_configured: o.reviewer_configured,
            witness_configured: this.data.witness.configured,
            witness_mode: this.data.witness.configured ? `${(this.data.witness.method ?? 'POST').toLowerCase()}_${this.data.witness.body ?? 'json'}` : 'not_configured',
            mode: o.permission.mode,
          },
        };
      case 'integrity.accept': {
        this.guardReady();
        if (!o.permission.integrity_locked) this.fail('not_locked');
        o.permission.integrity_locked = false;
        o.permission.lock_reason = null;
        this.emit('overview.changed', this.overview());
        return o.permission;
      }
      case 'settings.set_pre_quarantine': {
        this.guardReady();
        o.pre_quarantine = p.enabled === true;
        this.emit('overview.changed', this.overview());
        return { pre_quarantine: o.pre_quarantine };
      }

      // ---------------------------------------------------------------- 思考日志
      case 'journal.list': {
        let list = this.data.cycles;
        if (p.status) list = list.filter((c) => c.status === p.status);
        if (typeof p.before === 'string') {
          const i = list.findIndex((c) => c.cycle_id === p.before);
          list = i >= 0 ? list.slice(i + 1) : list;
        }
        const limit = typeof p.limit === 'number' ? p.limit : 20;
        return { cycles: list.slice(0, limit), has_more: list.length > limit };
      }

      // ---------------------------------------------------------------- 花费
      case 'spend.get':
        return this.spend();
      case 'spend.set_limits': {
        this.coreReady();
        const l = p.limits as SpendStatus['limits'];
        for (const k of ['daily', 'monthly', 'hourly'] as const) {
          const t = l?.[k];
          if (!t || typeof t.enabled !== 'boolean' || typeof t.limit_cny !== 'number' || !(t.limit_cny >= 0) || t.limit_cny > 100_000)
            this.fail('invalid_params', `${k} 阈值不正确`);
        }
        o.spend.limits = clone(l);
        const s = this.spend();
        this.emit('overview.changed', this.overview());
        return s;
      }
      case 'spend.grant_override': {
        this.coreReady();
        if (typeof p.reason !== 'string' || !p.reason.trim()) this.fail('invalid_params', '临时放行要写理由');
        if (p.hours === undefined && p.extra_cny === undefined) this.fail('invalid_params', '时长和额外金额至少给一个');
        o.spend.override = {
          reason: p.reason,
          granted_at: this.now().toISOString(),
          expires_at: typeof p.hours === 'number' ? new Date(this.now().getTime() + p.hours * 3_600_000).toISOString() : null,
          extra_cny: typeof p.extra_cny === 'number' ? p.extra_cny : null,
        };
        const s = this.spend();
        this.emit('overview.changed', this.overview());
        return s;
      }
      case 'spend.revoke_override': {
        this.coreReady();
        o.spend.override = null;
        const s = this.spend();
        this.emit('overview.changed', this.overview());
        return s;
      }

      // ---------------------------------------------------------------- 模型接口（Key 永不保存在模拟数据里，也永不返回）
      case 'models.get':
        return this.data.models;
      case 'models.set': {
        this.coreReady();
        const tier = p.tier as keyof MockData['models']['tiers'];
        if (!['triage', 'main', 'deep'].includes(tier)) this.fail('invalid_params');
        const cfg = p.config as import('./contract').ModelTierInput | null;
        if (cfg === null) {
          this.data.models.tiers[tier] = null;
          return this.data.models;
        }
        if (!mockBackendUrlOk(cfg.base_url, false))
          this.fail('invalid_params', 'base_url: only https, or http on loopback (127.0.0.1, ::1, localhost)');
        if (!cfg.model.trim()) this.fail('invalid_params', '模型名不能为空');
        const prev = this.data.models.tiers[tier];
        let keyStatus: ModelTierConfig['key_status'] = prev?.key_status ?? 'none';
        let envVar: string | null = prev?.key_env_var ?? null;
        switch (cfg.key.action) {
          case 'set':
            if (!cfg.key.value) this.fail('invalid_params', 'Key 为空');
            keyStatus = 'stored'; // 真实 Core 用 DPAPI 加密保存；模拟层直接丢弃
            envVar = null;
            break;
          case 'env':
            if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(cfg.key.env_var)) this.fail('invalid_params', '环境变量名不正确');
            keyStatus = 'env';
            envVar = cfg.key.env_var;
            break;
          case 'clear':
            keyStatus = 'none';
            envVar = null;
            break;
          case 'keep':
            break;
        }
        if (cfg.thinking_effort !== undefined && !['default', 'none', 'low', 'medium', 'high'].includes(cfg.thinking_effort)) {
          this.fail('invalid_params', 'thinking_effort 必须是 default / none / low / medium / high');
        }
        const optionalPrices = [cfg.price.cached_input_per_mtok_cny, cfg.price.reasoning_output_per_mtok_cny];
        for (const pv of optionalPrices) {
          if (pv !== undefined && pv !== null && (typeof pv !== 'number' || !Number.isFinite(pv) || pv < 0 || pv > 100_000)) {
            this.fail('invalid_params', '可选单价必须是 0–100000 之间的数字');
          }
        }
        const thinkingEffort: ThinkingEffort = cfg.thinking_effort ?? 'default';
        this.data.models.tiers[tier] = {
          protocol: cfg.protocol,
          base_url: cfg.base_url,
          model: cfg.model,
          key_status: keyStatus,
          key_env_var: envVar,
          price: clone(cfg.price),
          use_system_proxy: cfg.use_system_proxy,
          thinking_effort: thinkingEffort,
          time_of_day_discount: cfg.time_of_day_discount ? clone(cfg.time_of_day_discount) : null,
        };
        return this.data.models;
      }
      case 'models.fetch': {
        this.coreReady();
        const protocol = p.protocol;
        const baseUrl = p.base_url;
        if (protocol !== 'openai_compatible' && protocol !== 'anthropic') {
          this.fail('invalid_params', 'protocol 必须是 openai_compatible 或 anthropic');
        }
        if (typeof baseUrl !== 'string' || !mockBackendUrlOk(baseUrl, false)) {
          return {
            ok: false,
            models: [],
            pricing: {},
            error: 'base_url: only https, or http on loopback (127.0.0.1, ::1, localhost)',
          };
        }
        const lower = baseUrl.toLowerCase();
        let models: string[];
        const pricing: Record<string, {
          input_per_mtok_cny: number;
          output_per_mtok_cny: number;
          cached_input_per_mtok_cny?: number | null;
          reasoning_output_per_mtok_cny?: number | null;
          source: 'gateway' | 'builtin';
        }> = {};
        if (protocol === 'anthropic') {
          models = ['claude-sonnet-4-5', 'claude-opus-4-1', 'claude-haiku-3-5'];
          pricing['claude-sonnet-4-5'] = { input_per_mtok_cny: 21.75, output_per_mtok_cny: 108.75, cached_input_per_mtok_cny: 2.18, reasoning_output_per_mtok_cny: 108.75, source: 'builtin' };
        } else if (lower.includes('deepseek')) {
          models = ['deepseek-chat', 'deepseek-reasoner'];
          pricing['deepseek-chat'] = { input_per_mtok_cny: 2, output_per_mtok_cny: 3, cached_input_per_mtok_cny: 0.2, reasoning_output_per_mtok_cny: null, source: 'builtin' };
          pricing['deepseek-reasoner'] = { input_per_mtok_cny: 2, output_per_mtok_cny: 3, cached_input_per_mtok_cny: 0.2, reasoning_output_per_mtok_cny: 3, source: 'builtin' };
        } else if (lower.includes('openrouter')) {
          models = ['deepseek/deepseek-chat', 'google/gemini-2.5-pro'];
          pricing['deepseek/deepseek-chat'] = { input_per_mtok_cny: 2.03, output_per_mtok_cny: 8.12, cached_input_per_mtok_cny: 0.51, reasoning_output_per_mtok_cny: null, source: 'gateway' };
          pricing['google/gemini-2.5-pro'] = { input_per_mtok_cny: 9.06, output_per_mtok_cny: 72.5, cached_input_per_mtok_cny: 2.27, reasoning_output_per_mtok_cny: 72.5, source: 'gateway' };
        } else if (lower.includes('127.0.0.1') || lower.includes('localhost') || lower.includes('[::1]')) {
          models = ['qwen2.5:14b', 'deepseek-r1:14b', 'llama3.3:70b'];
        } else {
          models = ['gpt-4.1', 'gpt-4.1-mini', 'o4-mini', 'deepseek-chat', 'deepseek-reasoner'];
          pricing['gpt-4.1'] = { input_per_mtok_cny: 14.5, output_per_mtok_cny: 58, cached_input_per_mtok_cny: 3.63, reasoning_output_per_mtok_cny: null, source: 'builtin' };
          pricing['deepseek-chat'] = { input_per_mtok_cny: 2, output_per_mtok_cny: 3, cached_input_per_mtok_cny: 0.2, reasoning_output_per_mtok_cny: null, source: 'builtin' };
        }
        return { ok: true, models, pricing };
      }
      case 'models.balance': {
        this.coreReady();
        const rawUrl = p.base_url;
        const tier = p.tier;
        const targetTier = tier ? this.data.models.tiers[tier] : null;
        const effectiveUrl = typeof rawUrl === 'string' && rawUrl.length > 0 ? rawUrl : targetTier?.base_url ?? '';
        if (rawUrl !== undefined && (typeof rawUrl !== 'string' || !mockBackendUrlOk(rawUrl, false))) {
          this.fail('invalid_params', 'base_url: only https, or http on loopback (127.0.0.1, ::1, localhost)');
        }
        if (!effectiveUrl) {
          return { ok: false, supported: false, message: '尚未配置模型接口，无法查询余额' };
        }
        const lower = effectiveUrl.toLowerCase();
        if (lower.includes('deepseek')) {
          return {
            ok: true,
            supported: true,
            provider: 'deepseek',
            currency: 'CNY',
            balance: 42.68,
            balance_cny: 42.68,
            granted_balance: 0,
            topped_up_balance: 42.68,
            is_available: true,
            checked_at: '2026-12-06T05:30:00Z',
            message: null,
          };
        }
        if (lower.includes('openrouter')) {
          return {
            ok: true,
            supported: true,
            provider: 'openrouter',
            currency: 'USD',
            balance: 10,
            balance_cny: 72.5,
            granted_balance: null,
            topped_up_balance: null,
            is_available: true,
            checked_at: '2026-12-06T05:30:00Z',
            message: null,
          };
        }
        return { ok: false, supported: false, message: '该网关未提供余额接口' };
      }
      case 'reviewer.get':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'reviewer.get takes no arguments');
        return this.data.reviewer;
      case 'reviewer.set': {
        this.guardReady();
        const next = this.reviewerSet(p);
        this.data.reviewer = next;
        o.reviewer_configured = next.configured;
        this.emit('overview.changed', this.overview());
        return next;
      }
      case 'witness.get':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'witness.get takes no arguments');
        return this.data.witness;
      case 'witness.set': {
        this.guardReady();
        const mode = (p.mode ?? 'set') as string;
        if (mode === 'off') {
          const extraKeys = Object.keys(p).filter((k) => k !== 'mode' && k !== 'action_id');
          if (extraKeys.length > 0) this.fail('invalid_args', `unknown field: ${extraKeys[0]}`);
          this.data.witness = emptyWitness();
        } else if (mode === 'set') {
          const urlRaw = p.url;
          if (typeof urlRaw !== 'string' || !mockBackendUrlOk(urlRaw, false)) this.fail('invalid_args', 'invalid witness url');
          const host = new URL(urlRaw).host;
          const method = p.method === 'GET' ? 'GET' : 'POST';
          const body = p.body === 'text' ? 'text' : 'json';
          const proxyUrl = typeof p.proxy_url === 'string' && p.proxy_url.trim() ? p.proxy_url.trim() : null;
          if (proxyUrl && !mockBackendUrlOk(proxyUrl, false)) this.fail('invalid_args', 'invalid proxy_url');
          this.data.witness = {
            configured: true,
            method,
            body,
            host,
            use_proxy: !!proxyUrl,
            proxy_url: proxyUrl ? new URL(proxyUrl).origin : null,
            last_ok_at: this.now().toISOString(),
            last_error: null,
            pending_count: 0,
          };
        } else {
          this.fail('invalid_args', 'mode must be set or off');
        }
        if (o.witness) {
          o.witness.remote = this.data.witness.configured ? 'ok' : 'not_configured';
          o.witness.remote_last_ok_at = this.data.witness.last_ok_at;
          o.witness.pending_count = this.data.witness.pending_count;
        }
        o.full_access_witness_gap = o.permission.mode === 'FullAccess' && !this.data.witness.configured;
        this.emit('overview.changed', this.overview());
        return this.data.witness;
      }
      case 'witness.test':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'witness.test takes no arguments');
        if (!this.data.witness.configured) return { ok: true, sent: false, status_code: null, error: 'not_configured' };
        this.data.witness.last_ok_at = this.now().toISOString();
        this.data.witness.last_error = null;
        return { ok: true, sent: true, status_code: 200, error: null };
      case 'proxy.get':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'proxy.get takes no arguments');
        return this.data.proxy;
      case 'proxy.set': {
        this.guardReady();
        const mode = (p.mode ?? 'set') as string;
        if (mode === 'off') {
          const extraKeys = Object.keys(p).filter((k) => k !== 'mode' && k !== 'action_id');
          if (extraKeys.length > 0) this.fail('invalid_args', `unknown field: ${extraKeys[0]}`);
          this.data.proxy = { configured: false, proxy_url: null };
        } else if (mode === 'set') {
          const raw = p.proxy_url;
          if (typeof raw !== 'string' || !mockBackendUrlOk(raw, false)) this.fail('invalid_args', 'invalid proxy_url');
          this.data.proxy = { configured: true, proxy_url: new URL(raw).origin };
        } else {
          this.fail('invalid_args', 'mode must be set or off');
        }
        o.outbound_proxy = { ...this.data.proxy };
        this.emit('overview.changed', this.overview());
        return this.data.proxy;
      }

      // ---------------------------------------------------------------- M6-4：出站代理规则管理
      case 'net_proxy.status':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'net_proxy.status takes no arguments');
        return this.data.netProxyStatus;
      case 'net_proxy.rules.get':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'net_proxy.rules.get takes no arguments');
        return this.data.netProxyRules;
      case 'net_proxy.rules.set': {
        this.guardReady();
        const allow = Array.isArray(p.platform_allowlist) ? (p.platform_allowlist as string[]) : this.data.netProxyRules.platform_allowlist;
        const block = Array.isArray(p.sandbox_blocklist) ? (p.sandbox_blocklist as string[]) : this.data.netProxyRules.sandbox_blocklist;
        const ports = Array.isArray(p.allowed_ports) ? (p.allowed_ports as number[]) : this.data.netProxyRules.allowed_ports;
        if (ports.length === 0 || ports.some((pt) => typeof pt !== 'number' || !Number.isInteger(pt) || pt < 1 || pt > 65535)) {
          this.fail('invalid_args', 'allowed_ports must be integers between 1 and 65535');
        }
        this.data.netProxyRules = {
          version: this.data.netProxyRules.version + 1,
          platform_allowlist: [...allow],
          sandbox_blocklist: [...block],
          allowed_ports: [...ports],
        };
        this.data.netProxyStatus = {
          ...this.data.netProxyStatus,
          platform_allowlist_count: allow.length,
          sandbox_blocklist_count: block.length,
          allowed_ports: [...ports],
        };
        this.emit('overview.changed', this.overview());
        return this.data.netProxyRules;
      }

      // ---------------------------------------------------------------- M6-4：技能系统
      case 'skills.list': {
        this.coreReady();
        const st = typeof p.status === 'string' ? p.status : null;
        const nm = typeof p.name === 'string' ? p.name.toLowerCase() : null;
        const lim = typeof p.limit === 'number' ? p.limit : 50;
        const filtered = this.data.skills
          .filter((sk) => (!st || sk.status === st) && (!nm || sk.name.toLowerCase() === nm))
          .slice(0, lim)
          .map(({ content: _c, content_sha256: _s, taint_sources: _t, reason: _r, resolved_at: _ra, resolution_reason: _rr, ...idx }) => idx);
        return { skills: filtered, count: filtered.length };
      }
      case 'skills.get': {
        this.coreReady();
        const id = typeof p.skill_id === 'string' ? p.skill_id : null;
        const nm = typeof p.name === 'string' ? p.name.toLowerCase() : null;
        const sk = id
          ? this.data.skills.find((x) => x.skill_id === id)
          : nm
            ? this.data.skills.find((x) => x.name.toLowerCase() === nm && x.status === 'active')
            : undefined;
        if (!sk) this.fail('not_found', '未找到指定技能');
        return { skill: sk };
      }
      case 'skills.approve': {
        this.coreReady();
        const sk = this.data.skills.find((x) => x.skill_id === p.skill_id);
        if (!sk) this.fail('not_found', '未找到指定技能');
        if (sk.status !== 'pending_approval') this.fail('invalid_state', '只有待审技能可以批准');
        const nowIso = this.now().toISOString();
        const reason = typeof p.reason === 'string' && p.reason.trim() ? p.reason.trim() : 'approved_by_user';
        for (const old of this.data.skills) {
          if (old.skill_id !== sk.skill_id && old.name.toLowerCase() === sk.name.toLowerCase() && old.status === 'active') {
            old.status = 'archived';
            old.updated_at = nowIso;
          }
        }
        sk.status = 'active';
        sk.updated_at = nowIso;
        sk.resolved_at = nowIso;
        sk.resolution_reason = reason;
        this.data.skillLedger.unshift({
          seq: (this.data.skillLedger[0]?.seq ?? 0) + 1,
          skill_id: sk.skill_id,
          name: sk.name,
          version: sk.version,
          action: 'approved',
          actor: 'user',
          from_status: 'pending_approval',
          to_status: 'active',
          cycle_id: sk.source_cycle_id,
          tainted: sk.tainted,
          provenance: sk.provenance,
          content_sha256: sk.content_sha256,
          reason,
          at: nowIso,
        });
        return { skill: sk };
      }
      case 'skills.reject': {
        this.coreReady();
        const sk = this.data.skills.find((x) => x.skill_id === p.skill_id);
        if (!sk) this.fail('not_found', '未找到指定技能');
        if (sk.status !== 'pending_approval') this.fail('invalid_state', '只有待审技能可以拒绝');
        const nowIso = this.now().toISOString();
        const reason = typeof p.reason === 'string' && p.reason.trim() ? p.reason.trim() : 'rejected_by_user';
        sk.status = 'archived';
        sk.updated_at = nowIso;
        sk.resolved_at = nowIso;
        sk.resolution_reason = reason;
        this.data.skillLedger.unshift({
          seq: (this.data.skillLedger[0]?.seq ?? 0) + 1,
          skill_id: sk.skill_id,
          name: sk.name,
          version: sk.version,
          action: 'rejected',
          actor: 'user',
          from_status: 'pending_approval',
          to_status: 'archived',
          cycle_id: sk.source_cycle_id,
          tainted: sk.tainted,
          provenance: sk.provenance,
          content_sha256: sk.content_sha256,
          reason,
          at: nowIso,
        });
        return { skill: sk };
      }
      case 'skills.archive': {
        this.coreReady();
        const sk = this.data.skills.find((x) => x.skill_id === p.skill_id);
        if (!sk) this.fail('not_found', '未找到指定技能');
        if (sk.status === 'archived') this.fail('invalid_state', '技能已归档');
        const nowIso = this.now().toISOString();
        const fromSt = sk.status;
        const reason = typeof p.reason === 'string' && p.reason.trim() ? p.reason.trim() : 'archived_by_user';
        sk.status = 'archived';
        sk.updated_at = nowIso;
        sk.resolved_at = sk.resolved_at ?? nowIso;
        sk.resolution_reason = reason;
        this.data.skillLedger.unshift({
          seq: (this.data.skillLedger[0]?.seq ?? 0) + 1,
          skill_id: sk.skill_id,
          name: sk.name,
          version: sk.version,
          action: 'archived',
          actor: 'user',
          from_status: fromSt,
          to_status: 'archived',
          cycle_id: sk.source_cycle_id,
          tainted: sk.tainted,
          provenance: sk.provenance,
          content_sha256: sk.content_sha256,
          reason,
          at: nowIso,
        });
        return { skill: sk };
      }
      case 'skills.ledger': {
        this.coreReady();
        const id = typeof p.skill_id === 'string' ? p.skill_id : null;
        const nm = typeof p.name === 'string' ? p.name.toLowerCase() : null;
        const lim = typeof p.limit === 'number' ? p.limit : 50;
        const entries = this.data.skillLedger
          .filter((e) => (!id || e.skill_id === id) && (!nm || e.name.toLowerCase() === nm))
          .slice(0, lim);
        return { entries, count: entries.length };
      }

      // ---------------------------------------------------------------- M6-4：成果交付
      case 'deliverables.list': {
        this.coreReady();
        const st = typeof p.status === 'string' ? p.status : null;
        const lim = typeof p.limit === 'number' ? p.limit : 50;
        const list = this.data.deliverables.filter((d) => !st || d.status === st).slice(0, lim);
        return { deliverables: list, count: list.length };
      }
      case 'deliverables.get': {
        this.coreReady();
        const d = this.data.deliverables.find((x) => x.deliverable_id === p.deliverable_id);
        if (!d) this.fail('not_found', '未找到指定成果卡片');
        return { deliverable: d };
      }
      case 'deliverables.approve': {
        this.coreReady();
        const d = this.data.deliverables.find((x) => x.deliverable_id === p.deliverable_id);
        if (!d) this.fail('not_found', '未找到指定成果卡片');
        if (d.status !== 'pending') this.fail('invalid_state', '只有待交付卡片可以批准');
        const nowIso = this.now().toISOString();
        if (this.data.tamperedDeliverableIds.includes(d.deliverable_id)) {
          d.status = 'invalidated';
          d.updated_at = nowIso;
          d.resolved_at = nowIso;
          d.resolution_reason = 'sha256_mismatch';
          this.fail('source_tampered', '源文件在审批后发生改动（SHA-256 不一致），已拒绝交付并作废卡片');
        }
        d.status = 'delivered';
        d.updated_at = nowIso;
        d.resolved_at = nowIso;
        d.resolution_reason = typeof p.reason === 'string' && p.reason.trim() ? p.reason.trim() : 'approved_by_user';
        d.items = d.items.map((it) => ({
          ...it,
          delivered_path: `桌面\\闲思成果\\${d.target_subdir ? `${d.target_subdir}\\` : ''}${it.relative_path.split(/[\\/]/).pop()}`,
          delivered_sha256: it.sha256,
        }));
        return { deliverable: d };
      }
      case 'deliverables.reject': {
        this.coreReady();
        const d = this.data.deliverables.find((x) => x.deliverable_id === p.deliverable_id);
        if (!d) this.fail('not_found', '未找到指定成果卡片');
        if (d.status !== 'pending') this.fail('invalid_state', '只有待交付卡片可以拒绝');
        const nowIso = this.now().toISOString();
        d.status = 'rejected';
        d.updated_at = nowIso;
        d.resolved_at = nowIso;
        d.resolution_reason = typeof p.reason === 'string' && p.reason.trim() ? p.reason.trim() : 'rejected_by_user';
        return { deliverable: d };
      }

      // ---------------------------------------------------------------- VD-2：虚拟桌面只读画中画与控制
      case 'vd.status':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'vd.status takes no arguments');
        return { ...this.data.virtualDesktopStatus };
      case 'vd.frame': {
        this.guardReady();
        const keys = Object.keys(p);
        if (keys.some((k) => k !== 'max_width')) this.fail('invalid_args', 'unexpected argument for vd.frame');
        if (p.max_width !== undefined) {
          const mw = p.max_width;
          if (typeof mw !== 'number' || !Number.isInteger(mw) || mw < 320 || mw > 1920) {
            this.fail('invalid_args', 'max_width must be an integer between 320 and 1920');
          }
        }
        return { ...this.data.virtualDesktopFrame };
      }
      case 'vd.pause': {
        this.guardReady();
        const keys = Object.keys(p);
        if (keys.some((k) => k !== 'reason')) this.fail('invalid_args', 'unexpected argument for vd.pause');
        if (p.reason !== undefined && (typeof p.reason !== 'string' || p.reason.length > 200)) {
          this.fail('invalid_args', 'reason must be a string up to 200 chars');
        }
        const nowIso = this.now().toISOString();
        this.data.virtualDesktopStatus.paused = true;
        this.data.virtualDesktopStatus.updated_at = nowIso;
        return {
          ok: true,
          active: this.data.virtualDesktopStatus.active,
          paused: true,
          session_id: this.data.virtualDesktopStatus.session_id,
          reason: typeof p.reason === 'string' ? p.reason : null,
          updated_at: nowIso,
        };
      }
      case 'vd.resume':
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_args', 'vd.resume takes no arguments');
        {
          const nowIso = this.now().toISOString();
          this.data.virtualDesktopStatus.paused = false;
          this.data.virtualDesktopStatus.updated_at = nowIso;
          return {
            ok: true,
            active: this.data.virtualDesktopStatus.active,
            paused: false,
            session_id: this.data.virtualDesktopStatus.session_id,
            updated_at: nowIso,
          };
        }
      case 'vd.stop': {
        this.guardReady();
        const keys = Object.keys(p);
        if (keys.some((k) => k !== 'reason')) this.fail('invalid_args', 'unexpected argument for vd.stop');
        if (p.reason !== undefined && (typeof p.reason !== 'string' || p.reason.length > 200)) {
          this.fail('invalid_args', 'reason must be a string up to 200 chars');
        }
        const nowIso = this.now().toISOString();
        this.data.virtualDesktopStatus = {
          active: false,
          paused: false,
          session_id: null,
          target_app: null,
          window_title: null,
          last_snapshot_id: null,
          frame_count: 0,
          last_action: null,
          last_error: null,
          updated_at: nowIso,
        };
        this.data.virtualDesktopFrame = {
          available: false,
          session_id: null,
          snapshot_id: null,
          frame_path: null,
          mime_type: 'image/svg+xml',
          data_url: null,
          image_base64: null,
          width: 0,
          height: 0,
          sha256: null,
          window_title: null,
          captured_at: null,
        };
        return {
          ok: true,
          active: false,
          paused: false,
          session_id: null,
          reason: typeof p.reason === 'string' ? p.reason : null,
          updated_at: nowIso,
        };
      }

      // ---------------------------------------------------------------- M8-3：审计浏览、自动规则、记忆与游戏清单
      case 'audit.list': {
        this.guardReady();
        const limit = typeof p.limit === 'number' ? p.limit : 50;
        const offset = typeof p.offset === 'number' ? p.offset : 0;
        if (!Number.isInteger(limit) || limit < 1 || limit > 200) this.fail('invalid_params', 'limit must be 1..200');
        if (!Number.isInteger(offset) || offset < 0) this.fail('invalid_params', 'offset must be >= 0');
        let items = [...this.data.auditItems];
        if (typeof p.action === 'string' && p.action.trim()) {
          items = items.filter((it) => it.action === p.action);
        }
        if (typeof p.outcome === 'string' && p.outcome.trim()) {
          const want = p.outcome.toLowerCase();
          items = items.filter((it) => it.outcome.toLowerCase() === want);
        }
        if (typeof p.since === 'string' && p.since.trim()) {
          const sinceMs = Date.parse(p.since);
          if (Number.isNaN(sinceMs)) this.fail('invalid_params', 'invalid since timestamp');
          items = items.filter((it) => Date.parse(it.timestamp) >= sinceMs);
        }
        return {
          total: items.length,
          chain_head_seq: this.data.auditChainHeadSeq,
          chain_head_hash: this.data.auditChainHeadHash,
          chain_intact: this.data.auditChainIntact,
          items: items.slice(offset, offset + limit),
        };
      }
      case 'rules.list': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'rules.list takes no arguments');
        return { items: this.data.autoRules };
      }
      case 'rules.set_enabled': {
        this.guardReady();
        if (typeof p.rule_id !== 'string' || !p.rule_id.trim()) this.fail('invalid_params', 'rule_id required');
        if (typeof p.enabled !== 'boolean') this.fail('invalid_params', 'enabled must be boolean');
        const rule = this.data.autoRules.find((r) => r.rule_id === p.rule_id);
        if (!rule) this.fail('rule_not_found', '未找到指定自动放行规则');
        rule.enabled = p.enabled;
        const nowIso = this.now().toISOString();
        return { ok: true, rule_id: rule.rule_id, enabled: rule.enabled, updated_at: nowIso };
      }
      case 'rules.delete': {
        this.guardReady();
        if (typeof p.rule_id !== 'string' || !p.rule_id.trim()) this.fail('invalid_params', 'rule_id required');
        const idx = this.data.autoRules.findIndex((r) => r.rule_id === p.rule_id);
        if (idx < 0) this.fail('rule_not_found', '未找到指定自动放行规则');
        const [removed] = this.data.autoRules.splice(idx, 1);
        if (!removed) this.fail('rule_not_found', '未找到指定自动放行规则');
        const nowIso = this.now().toISOString();
        return { ok: true, rule_id: removed.rule_id, deleted: true, updated_at: nowIso };
      }
      case 'memory.list': {
        this.coreReady();
        const limit = typeof p.limit === 'number' ? p.limit : 50;
        const offset = typeof p.offset === 'number' ? p.offset : 0;
        if (!Number.isInteger(limit) || limit < 1 || limit > 200) this.fail('invalid_params', 'limit must be 1..200');
        if (!Number.isInteger(offset) || offset < 0) this.fail('invalid_params', 'offset must be >= 0');
        let items = [...this.data.memories];
        if (typeof p.layer === 'string') {
          if (!['core', 'episodic', 'semantic'].includes(p.layer)) this.fail('invalid_params', 'invalid layer');
          items = items.filter((m) => m.layer === p.layer);
        }
        if (typeof p.tainted === 'boolean') {
          items = items.filter((m) => m.tainted === p.tainted);
        }
        if (typeof p.query === 'string' && p.query.trim()) {
          const q = p.query.trim().toLowerCase();
          items = items.filter(
            (m) =>
              m.title.toLowerCase().includes(q) ||
              m.preview.toLowerCase().includes(q) ||
              m.source.toLowerCase().includes(q),
          );
        }
        return {
          total: items.length,
          items: items.slice(offset, offset + limit),
        };
      }
      case 'memory.history': {
        this.coreReady();
        const limit = typeof p.limit === 'number' ? p.limit : 20;
        if (!Number.isInteger(limit) || limit < 1 || limit > 50) this.fail('invalid_params', 'limit must be 1..50');
        return {
          current_commit: this.data.memoryCurrentCommit,
          items: this.data.memoryHistory.slice(0, limit),
        };
      }
      case 'memory.rollback': {
        this.coreReady();
        if (typeof p.commit !== 'string' || !/^[0-9a-fA-F]{7,40}$/.test(p.commit)) {
          this.fail('invalid_params', 'commit must be 7..40 hex chars');
        }
        const commit = p.commit;
        const target = this.data.memoryHistory.find((h) => h.commit === commit || h.commit.startsWith(commit));
        if (!target) this.fail('commit_not_found', '未找到指定历史提交');
        const nowIso = this.now().toISOString();
        const newCommit = `f0${String(this.nextDecision++).padStart(5, '0')}a1b2c3d4`;
        this.data.memoryCurrentCommit = newCommit;
        this.data.memoryHistory.unshift({
          commit: newCommit,
          timestamp: nowIso,
          message: `revert(memory): rollback to ${target.commit.slice(0, 7)}${typeof p.reason === 'string' && p.reason.trim() ? ` (${p.reason.trim()})` : ''}`,
          files_changed: target.files_changed,
        });
        return { ok: true, rolled_back_to: target.commit, new_commit: newCommit, updated_at: nowIso };
      }
      case 'games.list': {
        this.coreReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'games.list takes no arguments');
        return { ...this.data.games, custom_processes: [...this.data.games.custom_processes] };
      }
      case 'games.set': {
        this.coreReady();
        if (!Array.isArray(p.custom_processes)) this.fail('invalid_params', 'custom_processes must be an array');
        const forbidden = new Set([
          'explorer.exe',
          'svchost.exe',
          'csrss.exe',
          'lsass.exe',
          'wininit.exe',
          'winlogon.exe',
          'services.exe',
          'smss.exe',
          'dwm.exe',
          'taskmgr.exe',
          'cmd.exe',
          'powershell.exe',
          'pwsh.exe',
          'xiansi.guard.exe',
          'xiansi.core.exe',
          'xiansi.supervisor.exe',
          'xiansi.shell.exe',
          'xiansi.confirm.exe',
        ]);
        const next: string[] = [];
        for (const item of p.custom_processes) {
          if (
            typeof item !== 'string' ||
            item.length < 5 ||
            item.length > 64 ||
            item.includes('..') ||
            !/^[A-Za-z0-9][A-Za-z0-9._-]{0,59}\.exe$/i.test(item) ||
            forbidden.has(item.toLowerCase())
          ) {
            this.fail('invalid_params', `非法或系统进程名: ${String(item)}`);
          }
          next.push(item);
        }
        const nowIso = this.now().toISOString();
        this.data.games = {
          ...this.data.games,
          custom_processes: next,
          updated_at: nowIso,
        };
        return { ok: true, custom_processes: next, updated_at: nowIso };
      }
      case 'bili.status': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'bili.status takes no arguments');
        return {
          ...this.data.biliStatus,
          emergency_stopped: o.permission.emergency_stopped,
        };
      }
      case 'bili.login.start': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'bili.login.start takes no arguments');
        if (o.permission.emergency_stopped) this.fail('emergency_stopped', '紧急停止中，已暂停启动登录浏览器');
        const nowIso = this.now().toISOString();
        this.data.biliStatus = {
          ...this.data.biliStatus,
          login_state: 'logging_in',
          updated_at: nowIso,
        };
        return {
          ok: true,
          started: true,
          login_state: 'logging_in',
          message: '已在隔离平台浏览器打开 B 站登录页，请使用小号亲手扫码登录。',
          login_url: 'https://passport.bilibili.com/login',
          started_at: nowIso,
        };
      }
      case 'bili.video.publish': {
        this.guardReady();
        const cardId = typeof p.card_id === 'string' && p.card_id.trim() ? p.card_id : undefined;
        const draftId = typeof p.draft_id === 'string' && p.draft_id.trim() ? p.draft_id : undefined;
        if (!cardId && !draftId) this.fail('invalid_params', 'card_id or draft_id required');
        const action = (typeof p.action === 'string' ? p.action : 'approve') as 'approve' | 'reject' | 'publish';
        if (action !== 'approve' && action !== 'reject' && action !== 'publish') {
          this.fail('invalid_params', 'invalid action');
        }
        const nowIso = this.now().toISOString();
        const card = cardId
          ? this.data.cards.find((c) => c.card_id === cardId)
          : this.data.cards.find((c) => c.action?.draft_id === draftId);
        if (action === 'reject') {
          if (card) {
            card.state = 'Rejected';
            this.data.decisions.unshift({
              id: this.nextDecision++,
              card_id: card.card_id,
              decision: 'Reject',
              actor: 'shell',
              at: nowIso,
              details: { method: 'bili.video.publish', reason: p.reason ?? null },
            });
            this.syncPending();
            this.emit('cards.changed', { reason: 'updated', card_ids: [card.card_id], batch_id: null });
            this.emit('overview.changed', this.overview());
          }
          return {
            ok: true,
            status: 'rejected',
            card_id: cardId ?? card?.card_id ?? null,
            draft_id: draftId ?? card?.action?.draft_id ?? null,
            message: '已拒绝发布，视频保留在草稿箱。',
          };
        }
        this.blockedByMode();
        if (card) {
          card.state = 'Executed';
          this.data.decisions.unshift({
            id: this.nextDecision++,
            card_id: card.card_id,
            decision: 'Confirm',
            actor: 'shell',
            at: nowIso,
            details: { method: 'bili.video.publish', draft_id: draftId ?? card.action?.draft_id ?? null },
          });
          this.syncPending();
          this.emit('cards.changed', { reason: 'updated', card_ids: [card.card_id], batch_id: null });
          this.emit('overview.changed', this.overview());
        }
        this.data.biliStatus.videos_uploaded_today = (this.data.biliStatus.videos_uploaded_today ?? 0) + 1;
        return {
          ok: true,
          status: 'published',
          bvid: 'BV1x94y1M7Xs',
          card_id: cardId ?? card?.card_id ?? null,
          draft_id: draftId ?? card?.action?.draft_id ?? null,
          published_at: nowIso,
          message: '视频已批准并提交发布。',
        };
      }
      case 'qq.channel.status': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'qq.channel.status takes no arguments');
        return {
          ...clone(this.data.qqStatus),
          emergency_stopped: o.permission.emergency_stopped,
        };
      }
      case 'qq.channel.config_get': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'qq.channel.config_get takes no arguments');
        return clone(this.data.qqConfig);
      }
      case 'qq.channel.config_set': {
        this.guardReady();
        const allowed = new Set(['bot_qq', 'owner_qq', 'ws_url', 'token', 'allowed_groups', 'friend_request_policy']);
        for (const k of Object.keys(p)) {
          if (!allowed.has(k)) this.fail('invalid_params', `不允许的多余字段: ${k}`);
        }
        const next = clone(this.data.qqConfig);
        if (p.bot_qq !== undefined) {
          if (typeof p.bot_qq !== 'number' || !Number.isInteger(p.bot_qq) || p.bot_qq < 1) {
            this.fail('invalid_params', 'bot_qq 必须是正整数');
          }
          next.bot_qq = p.bot_qq;
        }
        if (p.owner_qq !== undefined) {
          if (typeof p.owner_qq !== 'number' || !Number.isInteger(p.owner_qq) || p.owner_qq < 1) {
            this.fail('invalid_params', 'owner_qq 必须是正整数');
          }
          next.owner_qq = p.owner_qq;
        }
        if (p.ws_url !== undefined) {
          if (typeof p.ws_url !== 'string') this.fail('invalid_params', 'ws_url 必须是字符串');
          const wsErr = validateQqWsUrl(p.ws_url);
          if (wsErr) this.fail('invalid_params', wsErr);
          next.ws_url = p.ws_url;
        }
        if (p.token !== undefined) {
          if (typeof p.token !== 'string' || p.token.length > 512 || /[\u0000-\u001F\u007F]/.test(p.token)) {
            this.fail('invalid_params', 'token 长度不得超过 512 且不得含控制字符');
          }
          // 模拟 Guard：绝不保存明文 Token，仅记录已配置状态
          next.token_configured = p.token.length > 0;
        }
        if (p.allowed_groups !== undefined) {
          if (!Array.isArray(p.allowed_groups) || p.allowed_groups.length > 64) {
            this.fail('invalid_params', 'allowed_groups 必须是最多 64 项的数组');
          }
          const groups: number[] = [];
          for (const g of p.allowed_groups) {
            if (typeof g === 'number' && Number.isInteger(g) && g >= 1) {
              groups.push(g);
            } else if (typeof g === 'string' && /^\d{1,18}$/.test(g) && Number(g) >= 1) {
              groups.push(Number(g));
            } else {
              this.fail('invalid_params', 'allowed_groups 元素必须是正整数群号');
            }
          }
          next.allowed_groups = groups;
        }
        if (p.friend_request_policy !== undefined) {
          if (p.friend_request_policy !== 'card' && p.friend_request_policy !== 'deny') {
            this.fail('invalid_params', 'friend_request_policy 必须是 card 或 deny');
          }
          next.friend_request_policy = p.friend_request_policy;
        }
        this.data.qqConfig = next;
        return clone(next);
      }
      case 'qq.channel.generate_token': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'qq.channel.generate_token takes no arguments');
        this.data.qqConfig.token_configured = true;
        const n = this.nextDecision++;
        const oneTimeToken = `mockqqtok${String(n).padStart(8, '0')}a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f6071`;
        return {
          ok: true,
          token: oneTimeToken,
          token_configured: true,
          note: '此 Token 仅显示一次，请立即复制到协议端配置。',
        };
      }
      case 'qq.channel.connect': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'qq.channel.connect takes no arguments');
        if (o.permission.emergency_stopped) this.fail('emergency_stopped', '紧急停止中，无法连接 QQ 渠道');
        this.data.qqStatus = {
          ...this.data.qqStatus,
          state: 'connected',
          connected: true,
          self_id_verified: true,
          last_error: null,
          offline_imported: 0,
        };
        return {
          ...clone(this.data.qqStatus),
          emergency_stopped: o.permission.emergency_stopped,
        };
      }
      case 'qq.channel.disconnect': {
        this.guardReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'qq.channel.disconnect takes no arguments');
        this.data.qqStatus = {
          ...this.data.qqStatus,
          state: 'disconnected',
          connected: false,
        };
        return {
          ...clone(this.data.qqStatus),
          emergency_stopped: o.permission.emergency_stopped,
        };
      }
      case 'qq.channel.reset_circuit': {
        this.guardReady();
        for (const k of Object.keys(p)) {
          if (k !== 'action_id') this.fail('invalid_params', `不允许的多余字段: ${k}`);
        }
        if (p.action_id !== undefined && (typeof p.action_id !== 'string' || !/^[A-Za-z0-9_-]{1,64}$/.test(p.action_id))) {
          this.fail('invalid_params', 'action_id 格式无效');
        }
        this.data.qqStatus = {
          ...this.data.qqStatus,
          circuit_open: false,
          circuit_reason: null,
          last_error: null,
        };
        this.emit('overview.changed', this.overview());
        return {
          ...clone(this.data.qqStatus),
          emergency_stopped: o.permission.emergency_stopped,
        };
      }
      case 'qq.channel.friend_request_decide': {
        this.guardReady();
        for (const k of Object.keys(p)) {
          if (k !== 'request_id' && k !== 'approve') this.fail('invalid_params', `不允许的多余字段: ${k}`);
        }
        if (typeof p.request_id !== 'string' || !p.request_id.trim() || p.request_id.length > 128) {
          this.fail('invalid_params', 'request_id 必须是 1–128 字的非空字符串');
        }
        if (typeof p.approve !== 'boolean') {
          this.fail('invalid_params', 'approve 必须是布尔值');
        }
        const reqIdx = this.data.qqStatus.pending_friend_requests.findIndex((r) => r.request_id === p.request_id);
        if (reqIdx < 0) this.fail('friend_request_not_found', '好友申请不存在或已处理');
        const rec = this.data.qqStatus.pending_friend_requests[reqIdx]!;
        this.data.qqStatus.pending_friend_requests.splice(reqIdx, 1);
        const nowIso = this.now().toISOString();
        const newState = p.approve ? 'approved' : 'rejected';
        const card = rec.card_id ? this.data.cards.find((c) => c.card_id === rec.card_id) : undefined;
        if (card) {
          card.state = p.approve ? 'Executed' : 'Rejected';
          card.note = newState;
          this.data.decisions.unshift({
            id: this.nextDecision++,
            card_id: card.card_id,
            decision: p.approve ? 'Confirm' : 'Reject',
            actor: 'shell',
            at: nowIso,
            details: { method: 'qq.channel.friend_request_decide', request_id: rec.request_id, approve: p.approve },
          });
          this.syncPending();
        }
        this.emit('cards.changed', { reason: 'updated', card_ids: card ? [card.card_id] : [], batch_id: null });
        this.emit('overview.changed', this.overview());
        return {
          ok: true,
          request_id: rec.request_id,
          user_id: rec.user_id,
          approve: p.approve,
          state: newState,
        };
      }
      case 'memory.staged.list': {
        this.coreReady();
        const limit = typeof p.limit === 'number' ? p.limit : 50;
        if (!Number.isInteger(limit) || limit < 1 || limit > 100) this.fail('invalid_params', 'limit must be 1..100');
        const originFilter = typeof p.origin === 'string' ? p.origin : 'all';
        const platformFilter = typeof p.platform === 'string' && p.platform.trim() ? p.platform.trim().toLowerCase() : null;
        const isSocial = (item: (typeof this.data.stagedMemories)[number]): boolean => {
          if (item.origin_kind === 'external_social') return true;
          if (item.origin_kind === 'local_reflection') return false;
          const plat = (item.raw_conversation?.platform || item.platform || '').trim().toLowerCase();
          if (plat && !['local', 'external', 'external_web', 'model_inference', 'unknown'].includes(plat)) return true;
          return /^(bilibili|qq|external_platform)/i.test(item.source);
        };
        const filtered = this.data.stagedMemories
          .filter((item) => {
            if (platformFilter) {
              const plat = (item.raw_conversation?.platform || item.platform || '').trim().toLowerCase();
              if (plat !== platformFilter) return false;
            }
            if (originFilter === 'external_social') return isSocial(item);
            if (originFilter === 'local_reflection') return !isSocial(item);
            return true;
          })
          .sort((a, b) => Number(isSocial(b)) - Number(isSocial(a)));
        return {
          total: filtered.length,
          items: filtered.slice(0, limit).map((item) => ({
            ...item,
            origin_kind: item.origin_kind ?? (isSocial(item) ? 'external_social' : 'local_reflection'),
            raw_conversation: item.raw_conversation ? { ...item.raw_conversation } : undefined,
            risk_keywords: item.risk_keywords ? [...item.risk_keywords] : undefined,
          })),
        };
      }
      case 'memory.staged.approve': {
        this.coreReady();
        const hasId = typeof p.id === 'string' && p.id.trim().length > 0;
        const hasIds = Array.isArray(p.ids);
        if (hasId === hasIds) this.fail('invalid_params', 'provide either id or single-element ids');
        let targetId: string;
        if (hasId) {
          targetId = p.id as string;
        } else {
          const ids = p.ids as unknown[];
          if (ids.length !== 1 || typeof ids[0] !== 'string' || !ids[0].trim()) {
            this.fail('invalid_params', '反社工护栏：禁止批量批准，每次仅允许批准 1 条');
          }
          targetId = ids[0] as string;
        }
        const idx = this.data.stagedMemories.findIndex((x) => x.id === targetId);
        const item = idx >= 0 ? this.data.stagedMemories[idx] : undefined;
        if (!item) this.fail('not_found', '待审核记忆条目不存在');
        this.data.stagedMemories.splice(idx, 1);
        const nowIso = this.now().toISOString();
        const newCommit = `c9${String(this.nextDecision++).padStart(5, '0')}e8f7a6b5`;
        const mappedLayer =
          item.target_layer === 'core' || item.target_layer === 'core_memory'
            ? 'core'
            : item.target_layer === 'episodic'
              ? 'episodic'
              : 'semantic';
        this.data.memories.unshift({
          id: `MEM-PROMO-${item.id}`,
          layer: mappedLayer,
          title: `人工审核升格（${item.id}）`,
          preview: item.content,
          source: `approved:${item.source}`,
          tainted: false,
          updated_at: nowIso,
        });
        this.data.memoryCurrentCommit = newCommit;
        this.data.memoryHistory.unshift({
          commit: newCommit,
          timestamp: nowIso,
          message: `feat(memory): approve staged external memory ${item.id}`,
          files_changed: 1,
        });
        return { ok: true, approved_count: 1, new_commit: newCommit };
      }
      case 'memory.staged.reject': {
        this.coreReady();
        const hasId = typeof p.id === 'string' && p.id.trim().length > 0;
        const hasIds = Array.isArray(p.ids);
        if (hasId === hasIds) this.fail('invalid_params', 'provide either id or ids');
        const ids = hasId ? [p.id as string] : (p.ids as string[]);
        if (ids.length === 0 || ids.length > 50) this.fail('invalid_params', 'ids must have 1..50 items');
        const idSet = new Set(ids);
        const before = this.data.stagedMemories.length;
        this.data.stagedMemories = this.data.stagedMemories.filter((x) => !idSet.has(x.id));
        return { ok: true, rejected_count: before - this.data.stagedMemories.length };
      }
      case 'persona.public.get': {
        this.coreReady();
        if (Object.keys(p).length > 0) this.fail('invalid_params', 'persona.public.get takes no arguments');
        return { ...this.data.publicPersona };
      }
      case 'persona.public.set': {
        this.coreReady();
        if (typeof p.content !== 'string' || p.content.length > 32_768 || p.content.includes('\0')) {
          this.fail('invalid_params', 'invalid content');
        }
        const nowIso = this.now().toISOString();
        this.data.publicPersona = {
          ...this.data.publicPersona,
          content: p.content,
          exists: true,
          updated_at: nowIso,
        };
        return {
          ok: true,
          updated_at: nowIso,
          sha256: this.data.publicPersona.sha256 ?? null,
          bytes: new TextEncoder().encode(p.content).length,
        };
      }
      case 'translate.text': {
        this.coreReady();
        const allowedKeys = new Set(['text', 'target_lang']);
        for (const k of Object.keys(p)) {
          if (!allowedKeys.has(k)) this.fail('invalid_params', `unexpected param ${k}`);
        }
        if (typeof p.text !== 'string' || p.text.trim().length === 0 || p.text.length > 8000 || p.text.includes('\0')) {
          this.fail('invalid_params', 'text must be 1..8000 non-empty string');
        }
        const targetLang = p.target_lang === undefined ? 'zh-CN' : p.target_lang;
        if (targetLang !== 'zh-CN') {
          this.fail('invalid_params', 'target_lang only supports zh-CN');
        }
        if (this.translateResponder) {
          return this.translateResponder(p.text, targetLang);
        }
        if (isPredominantlyChinese(p.text)) {
          return {
            ok: true,
            translated: p.text,
            source_lang: 'zh-CN',
            target_lang: targetLang,
            skipped: true,
            cached: false,
            redacted: false,
            fallback: false,
            message: null,
          };
        }
        return {
          ok: true,
          translated: `【译文】${p.text}`,
          source_lang: 'en',
          target_lang: targetLang,
          skipped: false,
          cached: false,
          redacted: false,
          fallback: false,
          message: null,
        };
      }
      case '__unused_reviewer_set_tail' as MethodName: {
        this.guardReady();
        const next = this.reviewerSet(p);
        this.data.reviewer = next;
        o.reviewer_configured = next.configured;
        this.emit('overview.changed', this.overview());
        return next;
      }
    }
    return this.fail('unknown_method', String(method));
  }

  /**
   * 按 Guard `reviewer.set` 的规则模拟（`docs/handoff/Guard-审查配置.md`「新接口契约」第 2 节）：
   * 多余字段、类型错误、越界、互斥字段冲突一律 `invalid_args`，原配置不变。Key 从不保存在模拟数据里。
   */
  private reviewerSet(p: Record<string, unknown>): ReviewerConfig {
    const bad = (why: string): never => this.fail('invalid_args', why);
    const allowed = new Set([
      'mode',
      'protocol',
      'base_url',
      'model',
      'key_action',
      'api_key',
      'key_env_var',
      'input_price_per_million_cny',
      'output_price_per_million_cny',
      'timeout_seconds',
      'use_system_proxy',
    ]);
    for (const k of Object.keys(p)) if (!allowed.has(k)) bad(`unknown field: ${k}`);
    if (p.mode === 'off') {
      if (Object.keys(p).length !== 1) bad('mode=off takes no other fields');
      return emptyReviewer();
    }
    if (p.mode !== undefined && p.mode !== 'set') bad('mode must be set or off');
    if (p.protocol !== 'openai_compatible' && p.protocol !== 'anthropic') bad('protocol');
    if (typeof p.base_url !== 'string' || p.base_url.length < 1 || p.base_url.length > 2048 || !mockBackendUrlOk(p.base_url, true))
      bad('base_url must be https, or http on a loopback host');
    if (typeof p.model !== 'string' || !p.model.trim() || p.model.length > 256 || /[\u0000-\u001f\u007f]/.test(p.model)) bad('model');
    const num = (k: string, min: number, max: number, def: number, int = false): number => {
      const v = p[k];
      if (v === undefined) return def;
      if (typeof v !== 'number' || !Number.isFinite(v) || v < min || v > max || (int && !Number.isInteger(v))) bad(k);
      return v as number;
    };
    const priceIn = num('input_price_per_million_cny', 0, 100_000, 0);
    const priceOut = num('output_price_per_million_cny', 0, 100_000, 0);
    const timeout = num('timeout_seconds', 1, 20, 20, true);
    if (p.use_system_proxy !== undefined && typeof p.use_system_proxy !== 'boolean') bad('use_system_proxy');

    const prev = this.data.reviewer;
    let keyStatus: ReviewerConfig['key_status'];
    let envVar: string | null = null;
    switch (p.key_action) {
      case 'set':
        if (p.key_env_var !== undefined) bad('key_env_var not allowed');
        if (typeof p.api_key !== 'string' || !p.api_key.trim() || p.api_key.length > 4096 || /[\r\n\0]/.test(p.api_key)) bad('api_key');
        keyStatus = 'stored'; // 真实 Guard 用 DPAPI 加密保存；模拟层直接丢弃
        break;
      case 'env':
        if (p.api_key !== undefined) bad('api_key not allowed');
        if (typeof p.key_env_var !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(p.key_env_var)) bad('key_env_var');
        keyStatus = 'env';
        envVar = p.key_env_var as string;
        break;
      case 'keep':
      case 'clear':
        if (p.api_key !== undefined || p.key_env_var !== undefined) bad('api_key / key_env_var not allowed');
        if (p.key_action === 'keep') {
          if (prev.key_status === 'none') bad('no key to keep');
          keyStatus = prev.key_status;
          envVar = prev.key_env_var;
        } else keyStatus = 'none';
        break;
      default:
        return bad('key_action');
    }
    return {
      configured: keyStatus !== 'none',
      protocol: p.protocol as ReviewerConfig['protocol'],
      base_url: p.base_url as string,
      model: p.model as string,
      input_price_per_million_cny: priceIn,
      output_price_per_million_cny: priceOut,
      timeout_seconds: timeout,
      use_system_proxy: p.use_system_proxy === true,
      key_status: keyStatus,
      key_env_var: envVar,
    };
  }

  /** Guard 在紧急停止和完整性锁定时拒绝执行越权卡片（`ExecuteEscalation` 里的 `ModeMachine.BlockReason`）；删除卡片不受影响。 */
  private blockedByMode(): void {
    const p = this.data.overview.permission;
    if (p.integrity_locked) this.fail('integrity_locked');
    if (p.emergency_stopped) this.fail('emergency_stopped');
  }

  private endRunningCycle(status: 'interrupted'): void {
    const c = this.data.cycles.find((x) => x.status === 'running');
    if (c) {
      c.status = status;
      c.ended_at = this.now().toISOString();
      c.steps.push({ at: c.ended_at, phase: 'sleep', summary: '紧急停止：立即结束当前周期' });
      this.emit('journal.appended', { cycle_id: c.cycle_id });
    }
  }
}

/**
 * 模拟「后端」那一处的地址检查（独立于控制台表单的 `validation/baseUrl.ts`，故意不复用，
 * 这样测试能看出表单自己拦没拦）。Guard 的 `reviewer.set` 允许 `127.0.0.0/8`（`allow127Range = true`），
 * 简报给 Core 的 `models.set` 只列了 `127.0.0.1`、`::1`、`localhost`。
 */
function mockBackendUrlOk(raw: string, allow127Range: boolean): boolean {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return false;
  }
  if (u.username || u.password || u.hash || raw.includes('#')) return false;
  if (u.protocol === 'https:') return true;
  if (u.protocol !== 'http:') return false;
  const h = u.hostname.toLowerCase();
  if (h === 'localhost' || h === '[::1]' || h === '127.0.0.1') return true;
  return allow127Range && /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(h);
}
