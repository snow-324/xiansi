/**
 * 闲思控制台 ↔ Shell 的桥接层契约（M4，契约版本 1）。
 *
 * 传输：WebView2 Web 消息。
 *   - React → Shell：`window.chrome.webview.postMessage(<BridgeRequest 对象>)`
 *     （Shell 用 `WebMessageReceived` + `WebMessageAsJson` 读取，先核对 `e.Source` 是控制台的虚拟主机）。
 *   - Shell → React：`CoreWebView2.PostWebMessageAsJson(<BridgeResponse | BridgeEvent 的 JSON>)`
 *     （React 用 `window.chrome.webview.addEventListener('message', e => e.data)` 读取）。
 *
 * 原则：
 *   1. 带 `[Guard]` 标记的方法与审批管道（ADR-010）的同名方法一一对应，参数与结果字段原样转发；
 *      Shell 只做白名单 + 严格校验，不改语义（例外都在注释里写明）。
 *   2. 带 `[Shell]` 标记的方法由 `ShellHost` 实现（紧急停止要同时通知 Guard 与 Core 等）。
 *   3. 带 `[Core]` 标记的方法经 Supervisor 转发给 Core（活动模式、指令、思考日志、花费、模型接口）。
 *      这些方法 M4 时 Core 还没有，Shell 一侧实现时按这里的格式补上线路消息。
 *   4. React 拿不到任何令牌；Key 只从 React 发往 Shell（`models.set`），任何结果里都**不会**出现 Key。
 *   5. 所有来自大脑或文件系统的文字（路径、理由、文件名、步骤摘要）在 React 一侧都按不可信纯文本显示。
 *
 * 说明文档：`ui/src/bridge/README.md`；决策：`docs/adr/ADR-040-控制台桥接层契约.md`。
 */

export const CONTRACT_VERSION = 1 as const;

// ============================================================================ 信封

export interface BridgeRequest<M extends MethodName = MethodName> {
  v: typeof CONTRACT_VERSION;
  kind: 'request';
  /** 由 React 分配，单调递增的正整数；Shell 原样带回。 */
  id: number;
  method: M;
  params: MethodParams<M>;
}

export interface BridgeOkResponse<M extends MethodName = MethodName> {
  v: typeof CONTRACT_VERSION;
  kind: 'response';
  id: number;
  ok: true;
  result: MethodResult<M>;
}

export interface BridgeErrorResponse {
  v: typeof CONTRACT_VERSION;
  kind: 'response';
  id: number;
  ok: false;
  error: BridgeErrorInfo;
}

export type BridgeResponse<M extends MethodName = MethodName> = BridgeOkResponse<M> | BridgeErrorResponse;

export interface BridgeErrorInfo {
  /**
   * 错误代码。Guard 拒绝时原样带回 Guard 的 `code`（如 `invalid_transition`、`bad_confirmation_nonce`、
   * `card_not_found`、`emergency_stopped`）；Shell 自己的错误用下列代码之一。
   */
  code: GuardErrorCode | ShellErrorCode | (string & {});
  /** 给人看的说明（可能来自 Guard，按不可信文本显示）。 */
  message?: string;
}

export type ShellErrorCode =
  | 'unknown_method'
  | 'invalid_params'
  | 'guard_unavailable'
  | 'core_unavailable'
  | 'timeout'
  | 'internal_error';

export type GuardErrorCode =
  | 'invalid_args'
  | 'invalid_transition'
  | 'card_not_found'
  | 'bad_confirmation_nonce'
  | 'emergency_stopped'
  | 'integrity_locked'
  | 'fingerprint_mismatch';

export interface BridgeEvent<E extends EventName = EventName> {
  v: typeof CONTRACT_VERSION;
  kind: 'event';
  event: E;
  data: EventMap[E];
}

export type ShellToUiMessage = BridgeResponse | BridgeEvent;

// ============================================================================ 公共类型

/** ISO 8601 时间（带时区），例如 `2026-12-02T09:30:00+08:00`。 */
export type IsoTime = string;

/** 生命状态（托盘的五种状态，外加启动中）。对应 `ShellView.Tray`。 */
export type LifeState = 'starting' | 'sleeping' | 'awake' | 'yielding' | 'paused' | 'safe_mode';

/** 活动模式（总方案 6.4）。对应 Core 的 `ActivityMode`。 */
export type ActivityMode = 'full_autonomous' | 'steward_only' | 'respond_only' | 'paused';

/** 权限模式。与 Guard `mode.get` 的 `mode` 字段相同（C# 枚举名）。 */
export type PermissionMode = 'Sandbox' | 'FullAccess';

/** 分区。与 Guard 卡片的 `zone` 字段相同（C# 枚举名）。 */
export type Zone = 'Z0Forbidden' | 'Z1ReadOnly' | 'Z2Managed' | 'Z3Free';

export type CardState =
  | 'Pending'
  | 'AwaitingPermanentConfirm'
  | 'Executing'
  | 'Recycled'
  | 'PermanentlyDeleted'
  | 'Rejected'
  | 'Restored'
  | 'Voided'
  | 'Executed'
  /** 移入回收站后原项消失，但没能证实进了回收站（可能已被永久删除）：终态，Guard 同时告警（RT-01）。 */
  | 'DeletedUnverified';

export type CardKind = 'delete' | 'escalation';

export type CardLocation = 'InPlace' | 'Quarantined';

export type BreakerName = 'delete_flood' | 'repeated_error';

/** 越权原因代码（Guard `ActionMatrix`；卡片的 `note` 字段里，删除卡片带 `beyond_zone:` 前缀）。 */
export type EscalationCode =
  | 'zone_denied'
  | 'outside_work_dir'
  | 'cross_zone_move'
  | 'requires_full_access'
  | (string & {});

// ============================================================================ 卡片

/**
 * 卡片。字段与 Guard `CardRow.ToJson()`（`src/Xiansi.Guard/Engine/Deletion.cs`，M1 修复轮之后）**完全一致**，Shell 原样转发。
 *
 * 注意：Guard 已经把 `original_path`、`current_path`、`reason`、`action.source/destination/targets[].path`
 * 里的双向控制符、零宽字符、控制字符转义成 `⟦U+XXXX⟧` 文本，并把 `reason` 的换行压成空格（RT-14）；
 * **`action.content_preview` 没有净化**（原样的写入内容）。控制台对所有这些字段一律再做一次可见化，不依赖 Guard 做过。
 */
export interface Card {
  card_id: string;
  kind: CardKind;
  state: CardState;
  batch_id: string | null;
  /** 规范化后的主目标路径（不可信文本，Guard 已转义）。 */
  original_path: string;
  /** 文件当前所在路径（预隔离后是隔离区里的路径）。 */
  current_path: string;
  location: CardLocation;
  is_dir: boolean;
  /** 大脑写的理由（不可信文本，最后显示，标为「大脑所写」）。 */
  reason: string;
  zone: Zone;
  size: number;
  last_write_utc: IsoTime;
  created_at: IsoTime;
  /** 例如 `card`、`ticket_rejected:OutOfZone`、`escalation:move`。 */
  origin: string;
  ticket_id: string | null;
  /**
   * 原因代码，多项用 `;` 连接。越权卡片是 `ActionMatrix` 的代码（`zone_denied`、`outside_work_dir`、`cross_zone_move`），
   * 可能再接 `snapshot_required`；删除卡片可能是 `beyond_zone:zone_denied`、`semantic_review_flagged` 等。
   */
  note: string | null;
  last_error: string | null;
  reminder_due: boolean;
  superseded_by: string | null;
  /** 越权卡片才有：将要执行的完整动作（RT-04）。缺这个字段的越权卡片，控制台不允许批准。 */
  action?: CardActionSummary;
  /** 删除卡片执行成功后才有：回收站回执（RT-01，进了回收站的哪一项）。 */
  recycle_receipt?: RecycleReceipt;
  /** Guard 给出的显示告警：`bidi_control`、`zero_width`、`control_char`、`mixed_script`（RT-14）。 */
  display_warnings: string[];
}

/**
 * 越权卡片将要执行的动作：Guard `Escalation.BuildActionSummary()` 的输出，原样转发。
 * 字段按工具不同而有无：`move` 有源和目的地；`write_text`、`create_new_file` 有写入内容；`write_text` 还有快照信息。
 */
export interface CardActionSummary {
  /** Guard 工具名：`move`、`write_text`、`create_new_file`、`create_dir`、`read_text`、`list_dir`、`stat`。 */
  tool: string;
  /** 每个目标（主目标在前；移动时第二个是目的地）。 */
  targets: CardActionTarget[];
  /** 移动：源路径与分区。 */
  source?: string;
  source_zone?: Zone;
  /** 移动：目的地路径与**目的地所在分区**。 */
  destination?: string;
  destination_zone?: Zone;
  /** 写入方式：`overwrite`、`append`（改写），`create_new`（新建）。 */
  write_mode?: 'overwrite' | 'append' | 'create_new' | (string & {});
  /** 写入内容的前 2 KB（UTF-8）预览。**Guard 未净化**，不可信文本。 */
  content_preview?: string;
  /** 写入内容总字节数。 */
  content_bytes?: number;
  /** 预览是否被截断。 */
  content_truncated?: boolean;
  /** 完整写入内容的 SHA-256（小写十六进制）。 */
  content_sha256?: string;
  /** 是否会覆盖已有内容。 */
  will_overwrite?: boolean;
  /** 改写前快照：`will_snapshot`、`skipped_above_limit`（自由区里超过上限，不快照）、`snapshot_required`（非自由区超过上限：必须快照，执行会失败）。 */
  snapshot_status?: 'will_snapshot' | 'skipped_above_limit' | 'snapshot_required' | (string & {});
  /** 快照保留到何时。 */
  snapshot_retention_until?: IsoTime;
  /** `free_zone_purge_after_retention`（自由区：到期清除）、`non_free_recycled_after_retention`（其他分区：到期移进回收站）。 */
  snapshot_policy?: string;
  /** 后果代码：`into_free_zone`、`autostart_location`、`creates_executable`、`overwrites_existing`、`modifies_non_free_file`、`exceeds_snapshot_limit`、`reads_forbidden_zone`。 */
  consequences: string[];
}

export interface CardActionTarget {
  /** 参数名：`path`、`source`、`destination`。 */
  arg: string;
  /** 规范化后的路径（不可信文本，Guard 已转义）。 */
  path: string;
  zone: Zone;
  exists: boolean;
  is_dir: boolean;
  size: number;
}

export interface RecycleReceipt {
  bin_item?: string;
  info_file?: string;
  original_path?: string;
  original_size?: number;
}

export interface Decision {
  id: number;
  card_id: string;
  /** Guard 的 `CardEvent` 名：`Confirm`、`Reject`、`RequestPermanent`、`ConfirmPermanent`、`CancelPermanent`、`Restore`… */
  decision: string;
  /** `shell`、`shell:batch`、`ticket:<id>`、`rule:<id>` 等。 */
  actor: string;
  at: IsoTime;
  details: Record<string, unknown> | null;
}

export interface BatchItemResult {
  card_id: string;
  ok: boolean;
  status: string | null;
  code: string;
}

// ============================================================================ 总览

export interface SpendThreshold {
  enabled: boolean;
  /** 上限，人民币元。 */
  limit_cny: number;
}

export interface SpendLimits {
  daily: SpendThreshold;
  monthly: SpendThreshold;
  hourly: SpendThreshold;
}

export type SpendThresholdName = keyof SpendLimits;

/**
 * 花费状态。由 Core 的 `BudgetController.GetSnapshot()`（M3，`src/Xiansi.Llm/CostLedger.cs`）换算而来：
 * `breached_thresholds` 的 `daily_limit` / `monthly_limit` / `hourly_spike` 对应这里的 `daily` / `monthly` / `hourly`。
 */
export interface SpendStatus {
  limits: SpendLimits;
  /** 已用，人民币元（含 Guard 语义审查的费用）。 */
  used: { today_cny: number; month_cny: number; last_hour_cny: number };
  /** 本月其中 Guard 语义审查花掉的部分。 */
  guard_review_month_cny: number;
  /** 已触顶的阈值。 */
  capped: SpendThresholdName[];
  /** 自主唤醒是否因触顶而暂停（有临时放行时为 false）。你的指令照常执行、照常计费。 */
  autonomous_paused: boolean;
  /** 「临时放行」：同一时间只有一个。 */
  override: SpendOverride | null;
}

export interface SpendOverride {
  reason: string;
  granted_at: IsoTime;
  /** 到期时间；`null` = 不按时间到期（按额外金额用完为止）。 */
  expires_at: IsoTime | null;
  /** 额外放行的金额；`null` = 不按金额限制（按时间到期）。 */
  extra_cny: number | null;
}

export interface PermissionStatus {
  mode: PermissionMode;
  /** 全权限自动回到沙箱的时间；`null` 表示一直开着（或当前是沙箱）。 */
  expires_at: IsoTime | null;
  emergency_stopped: boolean;
  integrity_locked: boolean;
  lock_reason: string | null;
}

export interface BreakerStatus {
  name: BreakerName;
  tripped_at: IsoTime | null;
  detail: string | null;
}

export interface Alert {
  id: number;
  at: IsoTime;
  /** 例如 `card_reminder`、`snapshot_purge_failed`、`breaker_tripped`、`integrity`。 */
  kind: string;
  /** 不可信文本（可能含路径）。 */
  message: string;
}

export interface Overview {
  generated_at: IsoTime;
  life: {
    state: LifeState;
    /** 让路时命中的游戏进程名。 */
    game_process: string | null;
    /** 安全模式的原因（例如「10 分钟内崩溃 5 次」）。 */
    safe_mode_reason: string | null;
  };
  activity_mode: ActivityMode;
  next_alarm: { at: IsoTime; reason: string } | null;
  permission: PermissionStatus;
  breakers: BreakerStatus[];
  spend: SpendStatus;
  pending: { delete: number; escalation: number };
  alerts: Alert[];
  connections: { guard: boolean; core: boolean; security_alert: string | null };
  reviewer_configured: boolean;
  pre_quarantine: boolean;
}

// ============================================================================ 思考日志

export type WakeSource = 'alarm' | 'user_command' | 'boot' | 'resume';

export type CycleStatus = 'running' | 'completed' | 'interrupted' | 'yielded' | 'failed';

/** 认知周期的阶段（Core 的 `CycleState`，小写蛇形）。 */
export type CyclePhase =
  | 'wake'
  | 'snapshot'
  | 'recall'
  | 'decide'
  | 'act'
  | 'reflect'
  | 'commit'
  | 'set_alarm'
  | 'sleep';

export interface CycleStep {
  at: IsoTime;
  phase: CyclePhase;
  /** 这一步的摘要（大脑或 Core 写的，不可信文本）。 */
  summary: string;
  tool_call?: {
    tool: string;
    /** 参数摘要（不可信文本）。 */
    args_summary: string;
    ok: boolean;
    /** 结果代码，例如 `ok`、`pending_approval`、`zone_denied`。 */
    result_code: string;
    /** 结果摘要（不可信文本）。 */
    result_summary?: string;
    /** 若出了卡片。 */
    card_id?: string;
  };
}

export interface Cycle {
  cycle_id: string;
  wake_source: WakeSource;
  /** 闹钟理由或指令原文（不可信文本）。 */
  wake_detail: string | null;
  started_at: IsoTime;
  ended_at: IsoTime | null;
  status: CycleStatus;
  steps: CycleStep[];
  alarm_set: { at: IsoTime; reason: string } | null;
  cost_cny: number;
  tool_calls: number;
}

// ============================================================================ 模型接口

export type ModelTierName = 'triage' | 'main' | 'deep';

export type ModelProtocol = 'openai_compatible' | 'anthropic';

/** 模型接口（读出来的样子）。**没有 Key 字段**：只告诉你有没有、用的是哪种。 */
export interface ModelTierConfig {
  protocol: ModelProtocol;
  base_url: string;
  model: string;
  /** `none`：没填；`stored`：已用 DPAPI 加密保存（永不回显）；`env`：从环境变量读取。 */
  key_status: 'none' | 'stored' | 'env';
  /** `key_status = env` 时的变量名（只是名字，不是值）。 */
  key_env_var: string | null;
  price: { input_per_mtok_cny: number; output_per_mtok_cny: number };
  use_system_proxy: boolean;
}

/** 写入时 Key 的处理方式。 */
export type ModelKeyUpdate =
  | { action: 'keep' }
  | { action: 'set'; value: string }
  | { action: 'env'; env_var: string }
  | { action: 'clear' };

export interface ModelTierInput {
  protocol: ModelProtocol;
  base_url: string;
  model: string;
  key: ModelKeyUpdate;
  price: { input_per_mtok_cny: number; output_per_mtok_cny: number };
  use_system_proxy: boolean;
}

/** 审查模型用哪一档；`off` 表示不配置（失败即关闭：照样出卡片，只是没有审查意见）。 */
export type ReviewerSource = ModelTierName | 'off';

export interface ModelSettings {
  tiers: Record<ModelTierName, ModelTierConfig | null>;
  reviewer: ReviewerSource;
}

// ============================================================================ 方法表

export interface MethodMap {
  // ---------------------------------------------------------------- 总览 [Shell 聚合]
  /** [Shell] 总览快照：Shell 汇总 Guard `status` + `mode.get` + `alerts.list` 与 Core 的状态、闹钟、花费。 */
  'overview.get': { params: Record<string, never>; result: Overview };

  // ---------------------------------------------------------------- 紧急停止 [Shell]
  /** [Shell] `ShellHost.EmergencyStopAsync()`：Guard `emergency.stop`（切回沙箱 + 锁定）+ Core 结束周期并暂停。不需要二次确认。 */
  'emergency.stop': { params: Record<string, never>; result: { guard_ok: boolean; core_notified: boolean } };
  /** [Shell] `ShellHost.ResumeAsync()`：Guard `emergency.resume` + Core 恢复。仍停在沙箱模式。 */
  'emergency.resume': { params: Record<string, never>; result: { guard_ok: boolean; core_notified: boolean } };

  // ---------------------------------------------------------------- 权限模式 [Guard]
  /** [Guard] `mode.get`。 */
  'mode.get': { params: Record<string, never>; result: PermissionStatus };
  /** [Guard] `mode.set`：`hours` 省略 = 一直开着；1–168。切回沙箱不带 `hours`。结果同 `mode.get`。 */
  'mode.set': { params: { mode: 'sandbox' | 'full_access'; hours?: number }; result: PermissionStatus };

  // ---------------------------------------------------------------- 活动模式与指令 [Core]
  /** [Core] 切换活动模式（与权限模式独立）。 */
  'activity.set': { params: { mode: ActivityMode }; result: { mode: ActivityMode } };
  /**
   * [Shell→Core] `ShellHost.SendUserCommand(text)`。「暂停」时也照常执行（总方案 6.4，第 21 节第 41 条）。
   * 带 `ticket_id` 表示这条指令同时是删除授权（先用 `tickets.create` 建票据）。
   */
  'command.send': { params: { text: string; ticket_id?: string }; result: { command_id: string; accepted: boolean } };

  // ---------------------------------------------------------------- 卡片 [Guard]
  /** [Guard] `cards.list`。`state` 省略 = 全部。 */
  'cards.list': { params: { state?: CardState; limit?: number }; result: { cards: Card[] } };
  /** [Guard] `cards.confirm`：确认（删除卡片 → 回收站；越权卡片 → 只执行这一次）。`permanent: true` = 申请永久删除，结果里带 `confirm_nonce`。 */
  'cards.confirm': {
    params: { card_id: string; permanent?: boolean };
    result: Card & { status: string; confirm_nonce?: string };
  };
  /** [Guard] `cards.confirm_permanent`：用 `cards.confirm(permanent)` 拿到的确认码执行永久删除。 */
  'cards.confirm_permanent': { params: { card_id: string; nonce: string }; result: Card & { status: string } };
  /** [Guard] `cards.cancel_permanent`：放弃永久删除，回到待确认。 */
  'cards.cancel_permanent': { params: { card_id: string }; result: Card & { status: string } };
  /** [Guard] `cards.reject`。预隔离的卡片会被放回原处。 */
  'cards.reject': { params: { card_id: string }; result: Card & { status: string } };
  /** [Guard] `cards.restore`：把预隔离的文件放回原处（只对 `location = Quarantined` 有效）。 */
  'cards.restore': { params: { card_id: string }; result: Card & { status: string } };

  // ---------------------------------------------------------------- 批次 [Guard · RT-05]
  /**
   * [Guard] `batches.confirm_all`（M1 修复轮之后的格式）：必须带 `card_ids`，就是你在控制台看过的那几张。
   * Guard 只执行其中仍在该批次、仍待确认的**删除卡片**；越权卡片在结果里是 `code = escalation_requires_individual_confirm`，不执行；
   * 不在批次里或已不是待确认的卡片**不出现在结果里**（静默跳过）。批次里后加进来、不在 `card_ids` 里的卡片绝不执行。
   * 控制台本身就不会把越权卡片放进 `card_ids`。
   */
  'batches.confirm_all': {
    params: { batch_id: string; card_ids: string[] };
    result: { batch_id: string; results: BatchItemResult[] };
  };
  /** [Guard] `batches.reject_all`：Guard 允许省略 `card_ids`（= 整批），但控制台**总是**带上看过的卡片号。 */
  'batches.reject_all': {
    params: { batch_id: string; card_ids: string[] };
    result: { batch_id: string; results: BatchItemResult[] };
  };
  /** [Guard] `decisions.list`：历史决定，新的在前。 */
  'decisions.list': { params: { limit?: number }; result: { decisions: Decision[] } };

  // ---------------------------------------------------------------- 指令票据 [Guard]
  /** [Guard] `tickets.create`：控制台里明确的删除指令（2 小时有效）。 */
  'tickets.create': {
    params: { source: 'console'; text: string; scope_roots?: string[]; extensions?: string[]; max_items?: number };
    result: { ticket_id: string; expires_at: IsoTime };
  };
  /** [Guard] `tickets.revoke`。 */
  'tickets.revoke': { params: { ticket_id: string }; result: { ticket_id: string } };

  // ---------------------------------------------------------------- 告警、熔断、完整性 [Guard]
  /** [Guard] `alerts.list`：未确认的告警。 */
  'alerts.list': { params: Record<string, never>; result: { alerts: Alert[] } };
  /** [Guard] `alerts.ack`。 */
  'alerts.ack': { params: { alert_id: number }; result: { alert_id: number } };
  /** [Guard] `breakers.reset`。 */
  'breakers.reset': { params: { name: BreakerName }; result: { name: BreakerName } };
  /** [Guard] `integrity.verify`：`audit`、`config` 为 `ok` 或问题代码。 */
  'integrity.verify': { params: Record<string, never>; result: { audit: string; config: string } };
  /** [Guard] `integrity.accept`：以当前配置重新登记哈希并解锁（断链只标注不修复）。结果同 `mode.get`。 */
  'integrity.accept': { params: Record<string, never>; result: PermissionStatus };
  /** [Guard] `settings.set_pre_quarantine`。 */
  'settings.set_pre_quarantine': { params: { enabled: boolean }; result: { pre_quarantine: boolean } };

  // ---------------------------------------------------------------- 思考日志 [Core]
  /** [Core] 认知周期列表，新的在前。`status` 省略 = 全部；`before` 用于翻页（cycle_id）。 */
  'journal.list': {
    params: { status?: CycleStatus; limit?: number; before?: string };
    result: { cycles: Cycle[]; has_more: boolean };
  };

  // ---------------------------------------------------------------- 花费 [Core · LLM Router]
  /** [Core] 花费状态（总览里也有）。 */
  'spend.get': { params: Record<string, never>; result: SpendStatus };
  /** [Core] 改三道阈值，立即生效；每道都可以单独关闭。 */
  'spend.set_limits': { params: { limits: SpendLimits }; result: SpendStatus };
  /**
   * [Core] 触顶时「临时放行」：`BudgetController.GrantTemporaryOverride(reason, duration, extraCny)`。
   * `hours`、`extra_cny` 至少给一个。放行期间自主唤醒继续，花费照常记账。
   */
  'spend.grant_override': { params: { reason: string; hours?: number; extra_cny?: number }; result: SpendStatus };
  /** [Core] 提前结束临时放行：`BudgetController.RevokeTemporaryOverride()`。 */
  'spend.revoke_override': { params: Record<string, never>; result: SpendStatus };

  // ---------------------------------------------------------------- 模型接口 [Core · LLM Router]
  /** [Core] 读模型接口设置。**结果里永远没有 Key。** */
  'models.get': { params: Record<string, never>; result: ModelSettings };
  /** [Core] 写一个档位；`config: null` 表示清空这一档。Key 只随 `key.action = set` 发送一次，Core 用 DPAPI 加密保存。结果同 `models.get`。 */
  'models.set': { params: { tier: ModelTierName; config: ModelTierInput | null }; result: ModelSettings };
  /** [Core] 审查模型用哪一档（默认 triage）。 */
  'models.set_reviewer': { params: { reviewer: ReviewerSource }; result: ModelSettings };
}

export type MethodName = keyof MethodMap;
export type MethodParams<M extends MethodName> = MethodMap[M]['params'];
export type MethodResult<M extends MethodName> = MethodMap[M]['result'];

/** 全部方法名（Shell 的白名单应当与此完全一致）。 */
export const METHOD_NAMES = [
  'overview.get',
  'emergency.stop',
  'emergency.resume',
  'mode.get',
  'mode.set',
  'activity.set',
  'command.send',
  'cards.list',
  'cards.confirm',
  'cards.confirm_permanent',
  'cards.cancel_permanent',
  'cards.reject',
  'cards.restore',
  'batches.confirm_all',
  'batches.reject_all',
  'decisions.list',
  'tickets.create',
  'tickets.revoke',
  'alerts.list',
  'alerts.ack',
  'breakers.reset',
  'integrity.verify',
  'integrity.accept',
  'settings.set_pre_quarantine',
  'journal.list',
  'spend.get',
  'spend.set_limits',
  'spend.grant_override',
  'spend.revoke_override',
  'models.get',
  'models.set',
  'models.set_reviewer',
] as const satisfies readonly MethodName[];

// ============================================================================ 事件（Shell 主动推送）

export interface EventMap {
  /** 状态变化（生命状态、权限模式、闹钟、花费、熔断、告警、连接）：推送完整快照。 */
  'overview.changed': Overview;
  /** 卡片有新增或变化：React 收到后重新 `cards.list`。`batch_id` 为新卡片所在批次。 */
  'cards.changed': { reason: 'new' | 'updated'; card_ids: string[]; batch_id: string | null };
  /** 新告警（Guard 告警，或 Shell 的安全提示）。 */
  'alert.raised': Alert;
  /** `ShellHost.Notice`：需要提示你的文字（安全模式、冒充 Guard 等）。 */
  notice: { text: string; level: 'info' | 'warning' | 'error' };
  /** 思考日志有新周期或新步骤：React 收到后重新 `journal.list`。 */
  'journal.appended': { cycle_id: string };
}

export type EventName = keyof EventMap;

export const EVENT_NAMES = [
  'overview.changed',
  'cards.changed',
  'alert.raised',
  'notice',
  'journal.appended',
] as const satisfies readonly EventName[];

// ============================================================================ 常量

/** 单条消息上限（与审批管道单帧 1 MB 一致）。 */
export const MAX_MESSAGE_BYTES = 1024 * 1024;

/** 请求超时（毫秒）。紧急停止在 Shell 一侧也是 10 秒超时。 */
export const REQUEST_TIMEOUT_MS = 15_000;

/** 全权限时限的取值范围（小时），与 Guard `mode.set` 的 schema 一致。 */
export const FULL_ACCESS_HOURS_MIN = 1;
export const FULL_ACCESS_HOURS_MAX = 168;
