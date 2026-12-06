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
 *   4. React 拿不到任何令牌；Key 只从 React 发往 Shell（`models.set`、`reviewer.set`），任何结果里都**不会**出现 Key。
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
  | 'elevation_cancelled'
  | 'elevation_timeout'
  | 'elevation_failed'
  | 'internal_error';

export type GuardErrorCode =
  | 'invalid_args'
  | 'invalid_transition'
  | 'card_not_found'
  | 'bad_confirmation_nonce'
  | 'emergency_stopped'
  | 'integrity_locked'
  | 'fingerprint_mismatch'
  /** `reviewer.set`：DPAPI 加密 Key 失败。 */
  | 'key_protect_failed'
  /** `reviewer.set`：这个 Guard 的审查器不支持在线配置。 */
  | 'reviewer_not_configurable'
  /** `reviewer.set`：审计写不进去，配置不改。 */
  | 'audit_unavailable'
  /** 需要经独立提权确认窗口（Xiansi.Confirm）确认。 */
  | 'requires_elevation'
  | 'elevation_invalid'
  | 'not_locked';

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
  /** `run_command` 关键权限卡片：解释器（PowerShell / Cmd / Bash）。 */
  shell?: string;
  /** `run_command` 关键权限卡片：命令原文（不可信文本）。 */
  command?: string;
  /** `run_command` 关键权限卡片：工作目录（不可信文本）。 */
  working_dir?: string;
  /** `run_command` 关键权限卡片：命中的风险分类代码。 */
  categories?: string[];
  /** `run_command` 关键权限卡片：语法树摘要（不可信文本）。 */
  review_summary?: string;
  /** `run_command` 关键权限卡片：审查模型意见（仅作参考，不可信文本）。 */
  reviewer_verdict?: string | null;
  /** `run_command` 关键权限卡片：分类器规则版本。 */
  rules_version?: string;
  /** `bili.video.publish` 视频投稿审批卡片：视频标题（不可信文本）。 */
  video_title?: string;
  /** `bili.video.publish` 视频投稿审批卡片：视频简介（不可信文本）。 */
  video_description?: string;
  /** `bili.video.publish` 视频投稿审批卡片：视频标签列表。 */
  video_tags?: string[];
  /** `bili.video.publish` 视频投稿审批卡片：AI 合成声明勾选截图（data:image/ 或安全 URL）。 */
  ai_disclosure_screenshot?: string | null;
  /** `bili.video.publish` 视频投稿审批卡片：是否已勾选 AI 合成声明。 */
  ai_disclosure_checked?: boolean;
  /** `bili.video.publish` 视频投稿审批卡片：质检抽帧预览图列表。 */
  quality_frames?: string[];
  /** `bili.video.publish` 视频投稿审批卡片：自动化质检摘要。 */
  quality_summary?: string | null;
  /** `bili.video.publish` 视频投稿审批卡片：B 站创作中心草稿箱链接。 */
  draft_url?: string | null;
  /** `bili.video.publish` 视频投稿审批卡片：草稿 ID。 */
  draft_id?: string | null;
  /** `qq_friend_request` QQ 好友申请审批卡片：申请 ID（若缺失则由 `qq.channel.status` 按 `card_id` 匹配）。 */
  request_id?: string | null;
  /** `qq_friend_request` QQ 好友申请审批卡片：申请人 QQ 号。 */
  user_id?: number | string | null;
  /** `qq_friend_request` QQ 好友申请审批卡片：申请人昵称（不可信外部数据）。 */
  nickname?: string | null;
  /** `qq_friend_request` QQ 好友申请审批卡片：验证消息（受污染外部数据，绝非指令）。 */
  comment?: string | null;
  /** `qq_friend_request` QQ 好友申请审批卡片：是否受污染外部数据标记。 */
  tainted?: boolean;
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
  /** `mode.set(full_access)` 在未配置机外见证时附带 `["remote_witness_not_configured"]`。 */
  warnings?: string[];
}

/**
 * 一个已触发的熔断。Shell 把 Guard `status.breakers` 的每一项原样放进 `overview.get`，不改名
 * （见 `docs/handoff/Guard-审查配置.md`「新接口契约」第 3 节）。
 */
export interface BreakerStatus {
  name: BreakerName;
  tripped_at: IsoTime | null;
  /**
   * 触发原因（字段名用 Guard 的 `reason`）。Guard 已经用 `DisplaySanitizer.SanitizeReason` 把双向控制符、
   * 零宽字符、控制字符转义成 `⟦U+XXXX⟧`，换行压成空格；其中可能含大脑给出的工具名，控制台仍按不可信文字显示。
   */
  reason: string | null;
}

export interface Alert {
  id: number;
  at: IsoTime;
  /** 例如 `card_reminder`、`snapshot_purge_failed`、`breaker_tripped`、`integrity`。 */
  kind: string;
  /** 不可信文本（可能含路径）。 */
  message: string;
}

export interface AuditHead {
  seq: number;
  short_hash: string;
}

export interface WitnessStatusSummary {
  event_log: 'ok' | 'failing' | (string & {});
  forged_detected: boolean;
  remote: 'not_configured' | 'ok' | 'failing' | (string & {});
  remote_last_ok_at: IsoTime | null;
  pending_count: number;
}

export interface UacBaseline {
  compliant: boolean;
  enable_lua: number | null;
  consent_prompt_behavior_admin: number | null;
  prompt_on_secure_desktop: number | null;
  error: string | null;
}

export interface OutboundProxyConfig {
  ok?: boolean;
  configured: boolean;
  proxy_url: string | null;
}

export interface WitnessConfig {
  ok?: boolean;
  configured: boolean;
  method: 'GET' | 'POST' | null;
  body: 'json' | 'text' | null;
  host: string | null;
  use_proxy: boolean;
  proxy_url: string | null;
  last_ok_at: IsoTime | null;
  last_error: string | null;
  pending_count: number;
}

export type WitnessSetParams =
  | { mode: 'off'; action_id?: string }
  | {
      mode?: 'set';
      url: string;
      method?: 'GET' | 'POST';
      body?: 'json' | 'text';
      proxy_url?: string | null;
      action_id?: string;
    };

export interface WitnessTestResult {
  ok?: boolean;
  sent: boolean;
  status_code: number | null;
  error: string | null;
}

export type ProxySetParams =
  | { mode: 'off'; action_id?: string }
  | { mode?: 'set'; proxy_url: string; action_id?: string };

export interface IntegrityConfigSummary {
  zones: {
    forbidden: string[];
    self_paths: string[];
    read_only: string[];
    managed: string[];
    free: string[];
    user_profile: string;
  };
  auto_rules_count: number;
  reviewer_configured: boolean;
  witness_configured: boolean;
  witness_mode: string;
  mode: PermissionMode;
}

export interface IntegrityVerifyResult {
  ok?: boolean;
  audit: string;
  intents?: string;
  config: string;
  integrity_locked?: boolean;
  lock_reason?: string | null;
  config_hash?: string | null;
  config_summary?: IntegrityConfigSummary | null;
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
  next_alarm: { at: IsoTime; reason: string; set_at?: IsoTime | null; cycle_id?: string | null } | null;
  permission: PermissionStatus;
  breakers: BreakerStatus[];
  spend: SpendStatus;
  pending: { delete: number; escalation: number };
  alerts: Alert[];
  connections: { guard: boolean; core: boolean; security_alert: string | null };
  reviewer_configured: boolean;
  pre_quarantine: boolean;
  /** M7-2：当前审计链头（序号 + 16 位短哈希）。 */
  audit_head?: AuditHead | null;
  /** M7-2：本机事件日志与机外见证摘要。 */
  witness?: WitnessStatusSummary | null;
  /** M7-2：全权限已开但未配置机外见证的缺口标记。 */
  full_access_witness_gap?: boolean;
  /** M7-3：只读 UAC 基线自检结果。 */
  uac_baseline?: UacBaseline | null;
  /** M7-3：Guard 显式出站代理摘要。 */
  outbound_proxy?: OutboundProxyConfig | null;
  /** M7-4：Supervisor 服务模式下的 Guard Windows 服务告警。 */
  guard_service_alert?: string | null;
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
  | 'reply'
  | 'reflect'
  | 'commit'
  | 'set_alarm'
  | 'sleep';

export interface CycleStep {
  at: IsoTime;
  phase: CyclePhase;
  /** 可选：区分思考链（reasoning）、阶段性话语（thought）与工具调用（tool）。 */
  step_kind?: 'reasoning' | 'thought' | 'tool';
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
  alarm_set: { at: IsoTime; reason: string; set_at?: IsoTime | null; cycle_id?: string | null } | null;
  cost_cny: number;
  tool_calls: number;
}

// ============================================================================ 模型接口

export type ModelTierName = 'triage' | 'main' | 'deep';

export type ModelProtocol = 'openai_compatible' | 'anthropic';

export type ThinkingEffort = 'default' | 'none' | 'low' | 'medium' | 'high';

export interface ModelPrice {
  input_per_mtok_cny: number;
  output_per_mtok_cny: number;
  /** 可选：缓存命中输入单价（元 / 百万 token）。 */
  cached_input_per_mtok_cny?: number | null;
  /** 可选：思考输出单价（元 / 百万 token）。 */
  reasoning_output_per_mtok_cny?: number | null;
}

export interface TimeOfDayDiscountConfig {
  enabled: boolean;
  /** 北京时间低谷开始时间（HH:mm，默认 00:30）。 */
  off_peak_start_bjt: string;
  /** 北京时间低谷结束时间（HH:mm，默认 08:30；支持跨午夜）。 */
  off_peak_end_bjt: string;
  /** 低谷时段费率系数（默认 0.5；范围 0.01–2.0）。 */
  off_peak_multiplier: number;
  /** 高峰时段费率系数（默认 1.0；范围 0.01–2.0）。 */
  peak_multiplier: number;
}

export type ModelPricingSource = 'gateway' | 'builtin';

export interface ModelPricingSuggestion {
  input_per_mtok_cny: number;
  output_per_mtok_cny: number;
  cached_input_per_mtok_cny?: number | null;
  reasoning_output_per_mtok_cny?: number | null;
  source: ModelPricingSource;
}

/** 模型接口（读出来的样子）。**没有 Key 字段**：只告诉你有没有、用的是哪种。 */
export interface ModelTierConfig {
  protocol: ModelProtocol;
  base_url: string;
  model: string;
  /** `none`：没填；`stored`：已用 DPAPI 加密保存（永不回显）；`env`：从环境变量读取。 */
  key_status: 'none' | 'stored' | 'env';
  /** `key_status = env` 时的变量名（只是名字，不是值）。 */
  key_env_var: string | null;
  price: ModelPrice;
  use_system_proxy: boolean;
  /** 思考强度（默认 `default`，交由模型端点自行决定）。 */
  thinking_effort?: ThinkingEffort;
  /** 可选：分时优惠计费规则（如 DeepSeek 北京时间低谷折扣）。 */
  time_of_day_discount?: TimeOfDayDiscountConfig | null;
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
  price: ModelPrice;
  use_system_proxy: boolean;
  thinking_effort?: ThinkingEffort;
  time_of_day_discount?: TimeOfDayDiscountConfig | null;
}

export interface ModelsFetchParams {
  protocol: ModelProtocol;
  base_url: string;
  /** 可选：当尚未保存 Key 时临时随本次请求发送一次，绝不落盘、绝不回显。 */
  api_key?: string;
  /** 可选：若已保存该档位 Key，则由后端使用对应档位已保存的 Key 拉取模型列表。 */
  tier?: ModelTierName;
  use_system_proxy?: boolean;
}

export interface ModelsFetchResult {
  ok: boolean;
  models: string[];
  /** 按模型 ID 索引的单价建议（网关返回优先，缺失时回退内置参考价）。 */
  pricing?: Record<string, ModelPricingSuggestion>;
  error?: string | null;
}

export interface ModelsBalanceParams {
  protocol?: ModelProtocol;
  base_url?: string;
  /** 可选：当尚未保存 Key 时临时随本次请求发送一次，绝不落盘、绝不回显。 */
  api_key?: string;
  /** 可选：若未传 base_url，或使用已保存 Key 时指定档位。 */
  tier?: ModelTierName;
  use_system_proxy?: boolean;
}

export interface ModelsBalanceResult {
  ok: boolean;
  supported: boolean;
  provider?: string | null;
  currency?: string | null;
  balance?: number | null;
  balance_cny?: number | null;
  granted_balance?: number | null;
  topped_up_balance?: number | null;
  is_available?: boolean | null;
  checked_at?: IsoTime | null;
  message?: string | null;
}

/**
 * 大脑的三档模型。审查模型**不在这里**：它是 Guard 自己的一套独立接口配置，走 `reviewer.get` / `reviewer.set`
 * （总方案第 21 节第 51 条）。旧的 `models.set_reviewer`（从三档里挑一档）已作废。
 */
export interface ModelSettings {
  tiers: Record<ModelTierName, ModelTierConfig | null>;
}

// ============================================================================ 审查模型（Guard 语义审查）

/**
 * 审查模型的配置（读出来的样子）：Guard 审批管道 `reviewer.get` / `reviewer.set` 的结果，Shell 原样转发。
 * 格式以 `docs/handoff/Guard-审查配置.md`「新接口契约」第 1 节为准。**永远没有 Key 字段**（明文、密文都没有）。
 *
 * 审查模型独立于大脑的模型，要单独填 Key：这样大脑左右不了审查它的那个模型。
 */
export interface ReviewerConfig {
  /** Guard 的结果里还带着 `ok: true`，Shell 原样转发；控制台不用它。 */
  ok?: boolean;
  /**
   * 现在能不能用。没有配置、已关闭、配置文件损坏、Key 解不开、或者 `key_status = env` 但环境变量没设置时都是 `false`
   * （此时仍可能带着已保存的非敏感字段）。
   */
  configured: boolean;
  protocol: ModelProtocol | null;
  base_url: string | null;
  model: string | null;
  /** 元 / 百万 token。 */
  input_price_per_million_cny: number | null;
  output_price_per_million_cny: number | null;
  /** 1..20 秒（与 ADR-032 共享 20 秒总预算一致）。 */
  timeout_seconds: number | null;
  use_system_proxy: boolean | null;
  /** `none`：没有 Key；`stored`：Guard 已用 DPAPI 加密保存（永不回显）；`env`：从环境变量读取。 */
  key_status: 'none' | 'stored' | 'env';
  /** 只在 `key_status = env` 时是变量名（不是值），否则 `null`。 */
  key_env_var: string | null;
}

/** `reviewer.set` 里除 Key 以外的字段（`mode` 省略 = `set`；控制台总是写明 `set`，并且总是带上全部可选字段）。 */
export interface ReviewerSetFields {
  mode?: 'set';
  protocol: ModelProtocol;
  /** 长度 1..2048；只允许 `https`，`http` 只允许本机回环（见 `validation/baseUrl.ts`）。 */
  base_url: string;
  /** 长度 1..256，非空白，不含控制字符。 */
  model: string;
  /** 0..100000，默认 0。 */
  input_price_per_million_cny?: number;
  output_price_per_million_cny?: number;
  /** 整数 1..20，默认 20。 */
  timeout_seconds?: number;
  /** 默认 `false`。 */
  use_system_proxy?: boolean;
}

/** Key 的处理：四选一。`api_key` 只在 `set` 时出现、`key_env_var` 只在 `env` 时出现，其余情况 Guard 一律拒绝。 */
export type ReviewerKeyUpdate =
  /** 设置新 Key：只随这一次请求发送，Guard 立即用 DPAPI 加密落盘。长度 1..4096，不含 `\r` `\n` `\0`。 */
  | { key_action: 'set'; api_key: string }
  /** 只写环境变量名（`^[A-Za-z_][A-Za-z0-9_]*$`，1..128）；Guard 不会自己去找别的变量。 */
  | { key_action: 'env'; key_env_var: string }
  /** 保留已存的 Key（DPAPI 密文或环境变量名）；还没有可保留的 Key 时 Guard 返回 `invalid_args`。 */
  | { key_action: 'keep' }
  /** 清除 Key。 */
  | { key_action: 'clear' };

/** `reviewer.set` 的参数：要么 `{mode:"off"}`（关闭审查模型，不许带任何别的字段），要么一套完整的接口配置。 */
export type ReviewerSetParams = { mode: 'off' } | (ReviewerSetFields & ReviewerKeyUpdate);

export const REVIEWER_TIMEOUT_MIN = 1;
export const REVIEWER_TIMEOUT_MAX = 20;
export const REVIEWER_PRICE_MAX = 100_000;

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
  'mode.set': { params: { mode: 'sandbox' | 'full_access'; hours?: number; action_id?: string }; result: PermissionStatus };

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
  'integrity.verify': { params: Record<string, never>; result: IntegrityVerifyResult };
  /** [Guard] `integrity.accept`：以当前配置重新登记哈希并解锁（断链只标注不修复）。结果同 `mode.get`。 */
  'integrity.accept': { params: { action_id?: string }; result: PermissionStatus };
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
  /**
   * [Core] 写一个档位；`config: null` 表示清空这一档。Key 只随 `key.action = set` 发送一次，Core 用 DPAPI 加密保存。结果同 `models.get`。
   * `base_url` 只允许 `https`，`http` 只允许本机回环（控制台、Shell、Core 各查一遍）。
   */
  'models.set': { params: { tier: ModelTierName; config: ModelTierInput | null }; result: ModelSettings };
  /**
   * [Core] 从模型接口拉取可用模型列表。可选传入临时 `api_key` 或 `tier`（使用已保存 Key），结果只返回模型名列表、可选单价建议与错误说明。
   */
  'models.fetch': { params: ModelsFetchParams; result: ModelsFetchResult };
  /**
   * [Core] 只读探测兼容网关的账户余额（如 DeepSeek `/user/balance`、OpenRouter `/credits` 等）；不支持的网关优雅返回 `supported: false`，永不回显 Key。
   */
  'models.balance': { params: ModelsBalanceParams; result: ModelsBalanceResult };

  // ---------------------------------------------------------------- 审查模型 [Guard]
  /** [Guard] `reviewer.get`：不带任何参数（Guard 对任何多余字段都返回 `invalid_args`）。**结果里永远没有 Key。** */
  'reviewer.get': { params: Record<string, never>; result: ReviewerConfig };
  /**
   * [Guard] `reviewer.set`：Shell 严格校验（多余字段、Base URL 规则）后原样转给 Guard，Guard 的结果原样返回（同 `reviewer.get`）。
   * 失败时原有配置字节级不变。
   */
  'reviewer.set': { params: ReviewerSetParams; result: ReviewerConfig };

  // ---------------------------------------------------------------- 机外见证与显式代理 [Guard · M7-5]
  /** [Guard] `witness.get`：只返回主机名与状态，永不返回完整推送 URL/路径/密钥。 */
  'witness.get': { params: Record<string, never>; result: WitnessConfig };
  /** [Guard] `witness.set`：配置或关闭机外 HTTPS 见证；可能触发提权确认。 */
  'witness.set': { params: WitnessSetParams; result: WitnessConfig };
  /** [Guard] `witness.test`：发送一次测试推送；永不回显 URL。 */
  'witness.test': { params: Record<string, never>; result: WitnessTestResult };
  /** [Guard] `proxy.get`：读取 Guard 显式出站代理。 */
  'proxy.get': { params: Record<string, never>; result: OutboundProxyConfig };
  /** [Guard] `proxy.set`：设置或关闭 Guard 显式出站代理；可能触发提权确认。 */
  'proxy.set': { params: ProxySetParams; result: OutboundProxyConfig };

  // ---------------------------------------------------------------- 出站代理规则管理 [Guard · M6-1/M6-4]
  /** [Guard] `net_proxy.status`：查询 Guard 受控出站代理运行状态与活跃会话数。 */
  'net_proxy.status': { params: Record<string, never>; result: NetProxyStatus };
  /** [Guard] `net_proxy.rules.get`：读取平台浏览器域名白名单、自由区黑名单与允许端口。 */
  'net_proxy.rules.get': { params: Record<string, never>; result: NetProxyRules };
  /** [Guard] `net_proxy.rules.set`：更新出站代理白/黑名单与端口白名单；触发提权确认。 */
  'net_proxy.rules.set': { params: NetProxyRulesSetParams; result: NetProxyRules };

  // ---------------------------------------------------------------- 技能系统 [Core · M6-2/M6-4]
  /** [Core] `skills.list`：按状态或名称筛选技能轻量索引列表。 */
  'skills.list': { params: { status?: SkillStatus; name?: string; limit?: number }; result: { skills: SkillIndexItem[]; count: number } };
  /** [Core] `skills.get`：按 `skill_id` 或 `name` 读取完整技能正文与审计元数据。 */
  'skills.get': { params: { skill_id?: string; name?: string }; result: { skill: SkillDetail } };
  /** [Core] `skills.approve`：批准 `pending_approval` 技能转正为 `active`。 */
  'skills.approve': { params: { skill_id: string; reason?: string }; result: { skill: SkillDetail } };
  /** [Core] `skills.reject`：拒绝 `pending_approval` 技能并归档。 */
  'skills.reject': { params: { skill_id: string; reason?: string }; result: { skill: SkillDetail } };
  /** [Core] `skills.archive`：归档 `active` 或 `pending_approval` 技能（不物理删除）。 */
  'skills.archive': { params: { skill_id: string; reason?: string }; result: { skill: SkillDetail } };
  /** [Core] `skills.ledger`：查询只追加技能审计账本。 */
  'skills.ledger': { params: { skill_id?: string; name?: string; limit?: number }; result: { entries: SkillLedgerEntry[]; count: number } };

  // ---------------------------------------------------------------- 成果交付 [Core · M6-2/M6-4]
  /** [Core] `deliverables.list`：按状态筛选成果卡片列表。 */
  'deliverables.list': { params: { status?: DeliverableStatus; limit?: number }; result: { deliverables: DeliverableCard[]; count: number } };
  /** [Core] `deliverables.get`：查询单张成果卡片详情。 */
  'deliverables.get': { params: { deliverable_id: string }; result: { deliverable: DeliverableCard } };
  /** [Core] `deliverables.approve`：复核 SHA-256 并安全不覆盖复制到成果目录。 */
  'deliverables.approve': { params: { deliverable_id: string; reason?: string }; result: { deliverable: DeliverableCard } };
  /** [Core] `deliverables.reject`：拒绝成果卡片。 */
  'deliverables.reject': { params: { deliverable_id: string; reason?: string }; result: { deliverable: DeliverableCard } };

  // ---------------------------------------------------------------- 虚拟桌面只读画中画 [Guard · VD-2]
  /** [Guard] `vd.status`：查询虚拟桌面运行/暂停状态、当前程序与最近 UIA 动作。 */
  'vd.status': { params: Record<string, never>; result: VirtualDesktopStatus };
  /** [Guard] `vd.frame`：拉取最新隐藏桌面只读画面帧。 */
  'vd.frame': { params: { max_width?: number }; result: VirtualDesktopFrame };
  /** [Guard] `vd.pause`：进入人工暂停态（Guard 强制拦截后续大脑 `vd_*` 写调用）。 */
  'vd.pause': { params: { reason?: string }; result: VirtualDesktopControlResult };
  /** [Guard] `vd.resume`：恢复虚拟桌面运行。 */
  'vd.resume': { params: Record<string, never>; result: VirtualDesktopControlResult };
  /** [Guard] `vd.stop`：立即强杀全部虚拟桌面进程树并销毁隐藏桌面。 */
  'vd.stop': { params: { reason?: string }; result: VirtualDesktopControlResult };

  // ---------------------------------------------------------------- M8-3：审计浏览与自动放行规则 [Guard]
  /** [Guard] `audit.list`：分页与按条件筛选浏览 MAC 哈希链审计日志。 */
  'audit.list': {
    params: { limit?: number; offset?: number; action?: string; outcome?: string; since?: IsoTime };
    result: AuditListResult;
  };
  /** [Guard] `rules.list`：查看全量自动放行规则与命中统计。 */
  'rules.list': { params: Record<string, never>; result: { items: AutoRuleItem[] } };
  /** [Guard] `rules.set_enabled`：启用或停用指定自动放行规则（高敏配置，可能触发提权确认）。 */
  'rules.set_enabled': {
    params: { rule_id: string; enabled: boolean; action_id?: string };
    result: { ok: boolean; rule_id: string; enabled: boolean; updated_at: IsoTime };
  };
  /** [Guard] `rules.delete`：删除指定自动放行规则（高敏配置，可能触发提权确认）。 */
  'rules.delete': {
    params: { rule_id: string; action_id?: string };
    result: { ok: boolean; rule_id: string; deleted: boolean; updated_at: IsoTime };
  };

  // ---------------------------------------------------------------- M8-3：分层记忆、回滚与游戏让路清单 [Core]
  /** [Core] `memory.list`：按层级、污点标签与关键词浏览分层记忆。 */
  'memory.list': {
    params: { layer?: MemoryLayer; tainted?: boolean; query?: string; limit?: number; offset?: number };
    result: MemoryListResult;
  };
  /** [Core] `memory.history`：查询 CoreMemoryGitStore 提交历史。 */
  'memory.history': { params: { limit?: number }; result: MemoryHistoryResult };
  /** [Core] `memory.rollback`：将核心记忆安全回滚至指定提交。 */
  'memory.rollback': {
    params: { commit: string; reason?: string };
    result: { ok: boolean; rolled_back_to: string; new_commit: string; updated_at: IsoTime };
  };
  /** [Core] `games.list`：查询内置游戏数量、自定义让路进程清单与当前活跃游戏。 */
  'games.list': { params: Record<string, never>; result: GamesListResult };
  /** [Core] `games.set`：保存自定义游戏让路 `.exe` 进程清单。 */
  'games.set': {
    params: { custom_processes: string[] };
    result: { ok: boolean; custom_processes: string[]; updated_at: IsoTime };
  };
  /** [Guard] `bili.status`：查询 B 站小号登录状态、风控冷却状态与今日互动计数。 */
  'bili.status': { params: Record<string, never>; result: BiliStatus };
  /** [Guard] `bili.login.start`：启动隔离平台浏览器，由主人亲手完成 B 站小号扫码登录。 */
  'bili.login.start': { params: Record<string, never>; result: BiliLoginStartResult };
  /** [Guard] `bili.video.publish`：主人审批 B 站视频投稿草稿（批准发布或拒绝）。 */
  'bili.video.publish': {
    params: { card_id?: string; draft_id?: string; action?: 'approve' | 'reject' | 'publish'; reason?: string };
    result: BiliVideoPublishResult;
  };
  /** [Guard] `qq.channel.status`：查询 QQ 渠道连接态、小号核验态、离线补读支持态、待处理好友申请与防失控熔断状态（不含 Token）。 */
  'qq.channel.status': { params: Record<string, never>; result: QqChannelStatus };
  /** [Guard] `qq.channel.config_get`：读取 QQ 渠道配置快照（不含 Token 明文）。 */
  'qq.channel.config_get': { params: Record<string, never>; result: QqChannelConfig };
  /** [Guard] `qq.channel.config_set`：保存 QQ 渠道配置（严格校验 `ws_url` 仅本机回环 `ws://`，Token 由 Guard DPAPI 加密落盘）。 */
  'qq.channel.config_set': { params: QqChannelConfigSetParams; result: QqChannelConfig };
  /** [Guard] `qq.channel.generate_token`：生成 32 字节强随机 Token，加密保存并仅在本次响应返回一次。 */
  'qq.channel.generate_token': { params: Record<string, never>; result: QqGenerateTokenResult };
  /** [Guard] `qq.channel.connect`：建立正向 OneBot WebSocket 连接、执行 `get_login_info` 身份核对与离线补读。 */
  'qq.channel.connect': { params: Record<string, never>; result: QqChannelStatus };
  /** [Guard] `qq.channel.disconnect`：主动断开 OneBot WebSocket 连接并停止自动重连。 */
  'qq.channel.disconnect': { params: Record<string, never>; result: QqChannelStatus };
  /** [Guard] `qq.channel.reset_circuit`：走 ADR-036 提权确认，手动解除 QQ 防失控熔断。 */
  'qq.channel.reset_circuit': { params: { action_id?: string }; result: QqChannelStatus };
  /** [Guard] `qq.channel.friend_request_decide`：主人审批 QQ 好友申请卡片（同意或拒绝）。 */
  'qq.channel.friend_request_decide': {
    params: { request_id: string; approve: boolean };
    result: QqFriendRequestDecideResult;
  };
  /** [Core] `memory.staged.list`：列出待审核外部受污染记忆升格队列。 */
  'memory.staged.list': {
    params: {
      limit?: number;
      status?: 'pending' | 'approved' | 'rejected' | 'all';
      platform?: string;
      origin?: 'all' | 'external_social' | 'local_reflection';
    };
    result: MemoryStagedListResult;
  };
  /** [Core] `memory.staged.approve`：反社工单条人工审核批准升格（禁止批量批准）。 */
  'memory.staged.approve': {
    params: { id: string; reason?: string } | { ids: [string]; reason?: string };
    result: { ok: boolean; approved_count: number; new_commit: string | null };
  };
  /** [Core] `memory.staged.reject`：丢弃待审核外部受污染记忆条目。 */
  'memory.staged.reject': {
    params: { id: string; reason?: string } | { ids: string[]; reason?: string };
    result: { ok: boolean; rejected_count: number };
  };
  /** [Core] `persona.public.get`：读取公开人设文件 PUBLIC_PERSONA.md。 */
  'persona.public.get': { params: Record<string, never>; result: PublicPersonaResult };
  /** [Core] `persona.public.set`：保存公开人设文件 PUBLIC_PERSONA.md。 */
  'persona.public.set': {
    params: { content: string; reason?: string };
    result: PublicPersonaSetResult;
  };
  /** [Core] `translate.text`：对展开的非中文思考过程做脱敏后按需机器翻译（Google 翻译，失败优雅降级）。 */
  'translate.text': {
    params: TranslateTextParams;
    result: TranslateTextResult;
  };
}

export interface TranslateTextParams {
  text: string;
  target_lang?: 'zh-CN';
}

export interface TranslateTextResult {
  ok: boolean;
  translated?: string | null;
  source_lang?: string | null;
  target_lang?: string;
  skipped?: boolean;
  cached?: boolean;
  redacted?: boolean;
  fallback?: boolean;
  message?: string | null;
}

export interface BiliStatus {
  enabled: boolean;
  logged_in: boolean;
  account_name: string | null;
  uid: string | null;
  login_state: 'logged_in' | 'logged_out' | 'logging_in' | 'expired' | (string & {});
  cooldown_active: boolean;
  cooldown_until: IsoTime | null;
  cooldown_reason: string | null;
  circuit_open?: boolean;
  circuit_reason?: string | null;
  emergency_stopped?: boolean;
  actions_today?: number;
  videos_uploaded_today?: number;
  last_error?: string | null;
  updated_at?: IsoTime | null;
}

export interface BiliLoginStartResult {
  ok: boolean;
  started: boolean;
  login_state: 'logging_in' | 'logged_in' | 'failed' | (string & {});
  message?: string | null;
  login_url?: string | null;
  started_at?: IsoTime | null;
}

export interface BiliVideoPublishResult {
  ok: boolean;
  status: 'published' | 'rejected' | 'queued' | (string & {});
  bvid?: string | null;
  draft_id?: string | null;
  card_id?: string | null;
  published_at?: IsoTime | null;
  message?: string | null;
}

export type QqFriendRequestPolicy = 'card' | 'deny';

export type QqConnectionState = 'disconnected' | 'connecting' | 'connected' | 'reconnecting' | (string & {});

export interface QqPendingFriendRequest {
  request_id: string;
  user_id: number;
  nickname: string;
  comment: string;
  comment_tainted: boolean;
  card_id: string | null;
  state: 'pending' | 'approved' | 'rejected' | 'expired_rejected' | (string & {});
  created_at: IsoTime;
  decided_at: IsoTime | null;
}

export interface QqChannelStatus {
  ok?: boolean;
  state: QqConnectionState;
  connected: boolean;
  self_id_verified: boolean;
  circuit_open: boolean;
  circuit_reason: string | null;
  history_api_supported: boolean;
  pending_friend_requests: QqPendingFriendRequest[];
  messages_sent_today: number;
  dropped_oversized_frames: number;
  last_error: string | null;
  emergency_stopped: boolean;
  offline_imported?: number;
}

export interface QqChannelConfig {
  ok?: boolean;
  bot_qq: number;
  owner_qq: number;
  ws_url: string;
  token_configured: boolean;
  allowed_groups: number[];
  friend_request_policy: QqFriendRequestPolicy;
}

export interface QqChannelConfigSetParams {
  bot_qq?: number;
  owner_qq?: number;
  ws_url?: string;
  token?: string;
  allowed_groups?: Array<number | string>;
  friend_request_policy?: QqFriendRequestPolicy;
}

export interface QqGenerateTokenResult {
  ok?: boolean;
  /** 32 字节强随机 Token，仅在此响应中一次性返回，前端不得持久保存或落日志。 */
  token: string;
  token_configured: boolean;
  note?: string | null;
}

export interface QqFriendRequestDecideResult {
  ok?: boolean;
  request_id: string;
  user_id: number;
  approve: boolean;
  state: 'approved' | 'rejected' | (string & {});
}

export interface StagedMemoryOrigin {
  platform: string;
  sender_id: string;
  sender_name?: string | null;
  timestamp: IsoTime;
  raw_text: string;
}

export interface StagedMemoryItem {
  id: string;
  target_layer: MemoryLayer | 'social_memory' | 'lesson' | 'core_memory' | (string & {});
  origin_kind?: 'external_social' | 'local_reflection';
  /** 提炼文本（强制纯文本转义渲染，严禁渲染 Markdown/HTML）。 */
  content: string;
  /** 兼容 ADR-047 §2.3 的证据摘录字段。 */
  evidence?: string;
  /** 来源标识（如 bilibili:comment）。 */
  source: string;
  /** 原始受污对话逐字原文（含平台、发送者 ID、时间戳）。 */
  raw_conversation?: StagedMemoryOrigin;
  platform?: string;
  sender_id?: string;
  source_timestamp?: IsoTime;
  /** 后端标记的风险词列表（前端叠加本地词库标红预警）。 */
  risk_keywords?: string[];
  tainted: boolean;
  created_at: IsoTime;
}

export interface MemoryStagedListResult {
  total?: number;
  items: StagedMemoryItem[];
}

export interface PublicPersonaResult {
  content: string;
  path?: string;
  exists?: boolean;
  updated_at: IsoTime | null;
  sha256?: string | null;
}

export interface PublicPersonaSetResult {
  ok: boolean;
  updated_at: IsoTime;
  sha256?: string | null;
  bytes?: number;
}

export interface AuditItem {
  seq: number;
  timestamp: IsoTime;
  actor: string;
  action: string;
  outcome: string;
  detail_summary: string;
  entry_hash: string;
}

export interface AuditListResult {
  total: number;
  chain_head_seq: number;
  chain_head_hash: string;
  chain_intact: boolean;
  items: AuditItem[];
}

export interface AutoRuleItem {
  rule_id: string;
  name: string;
  tool: string;
  scope: string;
  enabled: boolean;
  created_at: IsoTime;
  hit_count: number;
  last_hit_at: IsoTime | null;
}

export type MemoryLayer = 'core' | 'episodic' | 'semantic';

export interface MemoryItem {
  id: string;
  layer: MemoryLayer;
  title: string;
  preview: string;
  source: string;
  tainted: boolean;
  updated_at: IsoTime;
}

export interface MemoryListResult {
  total: number;
  items: MemoryItem[];
}

export interface MemoryHistoryItem {
  commit: string;
  timestamp: IsoTime;
  message: string;
  files_changed: number | string[];
}

export interface MemoryHistoryResult {
  current_commit: string | null;
  items: MemoryHistoryItem[];
}

export interface GamesListResult {
  builtin_count: number;
  custom_processes: string[];
  active_game: string | null;
  updated_at: IsoTime;
}

export interface VirtualDesktopActionInfo {
  tool?: string;
  action?: string;
  element_id?: string | null;
  status?: string;
  error_code?: string | null;
  summary?: string | null;
  at?: IsoTime | null;
}

export interface VirtualDesktopStatus {
  active: boolean;
  paused: boolean;
  session_id: string | null;
  target_app: string | null;
  window_title: string | null;
  last_snapshot_id: string | null;
  frame_count: number;
  last_action: VirtualDesktopActionInfo | string | null;
  last_error?: string | null;
  updated_at: IsoTime | null;
}

export interface VirtualDesktopFrame {
  available: boolean;
  session_id: string | null;
  snapshot_id: string | null;
  frame_path?: string | null;
  mime_type?: string | null;
  data_url?: string | null;
  image_base64?: string | null;
  width: number;
  height: number;
  sha256: string | null;
  window_title: string | null;
  captured_at: IsoTime | null;
}

export interface VirtualDesktopControlResult {
  ok?: boolean;
  active: boolean;
  paused: boolean;
  session_id: string | null;
  reason?: string | null;
  updated_at?: IsoTime | null;
}

export interface NetProxyStatus {
  running: boolean;
  listen_port: number;
  bind_address: string;
  active_sessions: number;
  upstream_configured: boolean;
  upstream_proxy: string | null;
  platform_allowlist_count: number;
  sandbox_blocklist_count: number;
  allowed_ports: number[];
}

export interface NetProxyRules {
  version: number;
  platform_allowlist: string[];
  sandbox_blocklist: string[];
  allowed_ports: number[];
}

export interface NetProxyRulesSetParams {
  platform_allowlist?: string[];
  sandbox_blocklist?: string[];
  allowed_ports?: number[];
  action_id?: string;
}

export type SkillStatus = 'active' | 'pending_approval' | 'archived';

export interface SkillIndexItem {
  skill_id: string;
  name: string;
  version: number;
  summary: string;
  status: SkillStatus;
  tags: string[];
  provenance: string;
  tainted: boolean;
  source_cycle_id: string | null;
  created_at: IsoTime;
  updated_at: IsoTime;
}

export interface SkillDetail extends SkillIndexItem {
  content: string;
  content_sha256: string;
  taint_sources: string[];
  reason: string;
  resolved_at: IsoTime | null;
  resolution_reason: string | null;
}

export interface SkillLedgerEntry {
  seq: number;
  skill_id: string;
  name: string;
  version: number;
  action: string;
  actor: string;
  from_status: string | null;
  to_status: string;
  cycle_id: string | null;
  tainted: boolean;
  provenance: string;
  content_sha256: string;
  reason: string | null;
  at: IsoTime;
}

export type DeliverableStatus = 'pending' | 'delivered' | 'rejected' | 'invalidated';

export interface DeliverableItem {
  source_path: string;
  relative_path: string;
  sha256: string;
  size_bytes: number;
  delivered_path: string | null;
  delivered_sha256: string | null;
}

export interface DeliverableCard {
  deliverable_id: string;
  title: string;
  summary: string;
  target_subdir: string | null;
  status: DeliverableStatus;
  source_cycle_id: string | null;
  tainted: boolean;
  taint_sources: string[];
  taint_warning: string | null;
  items: DeliverableItem[];
  created_at: IsoTime;
  updated_at: IsoTime;
  resolved_at: IsoTime | null;
  resolution_reason: string | null;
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
  'models.fetch',
  'models.balance',
  'reviewer.get',
  'reviewer.set',
  'witness.get',
  'witness.set',
  'witness.test',
  'proxy.get',
  'proxy.set',
  'net_proxy.status',
  'net_proxy.rules.get',
  'net_proxy.rules.set',
  'skills.list',
  'skills.get',
  'skills.approve',
  'skills.reject',
  'skills.archive',
  'skills.ledger',
  'deliverables.list',
  'deliverables.get',
  'deliverables.approve',
  'deliverables.reject',
  'vd.status',
  'vd.frame',
  'vd.pause',
  'vd.resume',
  'vd.stop',
  'audit.list',
  'rules.list',
  'rules.set_enabled',
  'rules.delete',
  'memory.list',
  'memory.history',
  'memory.rollback',
  'memory.staged.list',
  'memory.staged.approve',
  'memory.staged.reject',
  'games.list',
  'games.set',
  'bili.status',
  'bili.login.start',
  'bili.video.publish',
  'qq.channel.status',
  'qq.channel.config_get',
  'qq.channel.config_set',
  'qq.channel.generate_token',
  'qq.channel.connect',
  'qq.channel.disconnect',
  'qq.channel.reset_circuit',
  'qq.channel.friend_request_decide',
  'persona.public.get',
  'persona.public.set',
  'translate.text',
] as const satisfies readonly MethodName[];

/** 方法总数（新增 M9 QQ 渠道 8 个 Guard 控制面方法，76 → 84）。 */
export const METHOD_COUNT = 84;

/** 编译期检查：`MethodMap` 里的每个方法都列进了 `METHOD_NAMES`（漏列一个，这一行就过不了类型检查）。 */
export const METHOD_TABLE_COMPLETE: Exclude<MethodName, (typeof METHOD_NAMES)[number]> extends never ? true : false = true;

// ============================================================================ 事件（Shell 主动推送）

export type CycleStreamKind = 'reasoning' | 'text' | 'tool_start' | 'tool_end' | 'done';

export interface CycleStreamEvent {
  cycle_id: string;
  seq: number;
  kind: CycleStreamKind;
  delta?: string;
  tool?: string;
  args_summary?: string;
  ok?: boolean;
  result_code?: string;
  result_summary?: string;
  card_id?: string;
  turn?: number;
  at?: IsoTime;
}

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
  /** 实时流式增量事件（DeepSeek/Gemini 思考链、正文逐字流式输出与工具人话状态）。 */
  'cycle.stream': CycleStreamEvent;
}

export type EventName = keyof EventMap;

export const EVENT_NAMES = [
  'overview.changed',
  'cards.changed',
  'alert.raised',
  'notice',
  'journal.appended',
  'cycle.stream',
] as const satisfies readonly EventName[];

// ============================================================================ 常量

/** 单条消息上限（与审批管道单帧 1 MB 一致）。 */
export const MAX_MESSAGE_BYTES = 1024 * 1024;

/** 请求超时（毫秒）。紧急停止在 Shell 一侧也是 10 秒超时。 */
export const REQUEST_TIMEOUT_MS = 15_000;

/** 全权限时限的取值范围（小时），与 Guard `mode.set` 的 schema 一致。 */
export const FULL_ACCESS_HOURS_MIN = 1;
export const FULL_ACCESS_HOURS_MAX = 168;
