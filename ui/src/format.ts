import type {
  ActivityMode,
  CardState,
  CycleStatus,
  CyclePhase,
  LifeState,
  ModelTierName,
  SpendThresholdName,
  ThinkingEffort,
  WakeSource,
  Zone,
} from './bridge/contract';

export const LIFE_LABELS: Record<LifeState, string> = {
  starting: '启动中',
  sleeping: '睡觉',
  awake: '醒着',
  yielding: '让路（你在打游戏）',
  paused: '暂停',
  safe_mode: '安全模式',
};

export const ACTIVITY_LABELS: Record<ActivityMode, string> = {
  full_autonomous: '全自主',
  steward_only: '仅管家',
  respond_only: '仅响应',
  paused: '暂停',
};

export const ACTIVITY_HINTS: Record<ActivityMode, string> = {
  full_autonomous: '自己定闹钟醒来，自己决定做什么',
  steward_only: '自主醒来时只做管家的事',
  respond_only: '不自主醒来，只响应你的指令',
  paused: '只停自主唤醒；你的指令照常执行，执行完回到暂停',
};

export const ZONE_LABELS: Record<Zone, string> = {
  Z0Forbidden: 'Z0 禁区',
  Z1ReadOnly: 'Z1 只读区',
  Z2Managed: 'Z2 托管区',
  Z3Free: 'Z3 自由区',
};

export function zoneLabel(z: string): string {
  return (ZONE_LABELS as Record<string, string>)[z] ?? z;
}

export const CARD_STATE_LABELS: Record<CardState, string> = {
  Pending: '待确认',
  AwaitingPermanentConfirm: '等待永久删除确认',
  Executing: '执行中',
  Recycled: '已移入回收站',
  PermanentlyDeleted: '已永久删除',
  Rejected: '已拒绝',
  Restored: '已放回原处',
  Voided: '已作废',
  Executed: '已执行',
  DeletedUnverified: '原文件已消失，但没能证实进了回收站',
};

export function cardStateLabel(s: string): string {
  return (CARD_STATE_LABELS as Record<string, string>)[s] ?? s;
}

export const ESCALATION_REASONS: Record<string, string> = {
  zone_denied: '超出这个分区允许的动作',
  outside_work_dir: '托管区里只能在「_闲思」子目录新建，这次在别处',
  cross_zone_move: '跨分区移动',
  requires_full_access: '这个动作只有全权限模式才允许',
  semantic_review_flagged: '语义审查标记了这次申请',
  zone_root_denied: '目标是分区的根目录',
  snapshot_required: '文件超过快照上限，又不在自由区：Guard 要求先快照，按现在的设置执行会失败',
  beyond_zone: '超出分区权限',
  high_risk_command: '命中高危命令分类，需你本人确认后执行',
};

export const LOCK_REASON_LABELS: Record<string, string> = {
  baseline_unconfirmed: '首次启动或锚点缺失，尚未确认配置基线（TOFU 已作废）',
  config_hash_mismatch: '配置文件哈希与已登记基线不一致（可能被绕过审批管道改动）',
  intent_chain_mismatch: '意图日志与审计哈希链不一致（疑似伪造或篡改）',
  witness_mismatch: '审计链与 Windows 事件日志见证不匹配（疑似回滚或重算整链）',
  witness_flood_or_missing: '事件日志见证缺失或遭泛洪遮蔽，无法验证审计链完整性',
  audit_chain_broken: '审计日志哈希链断裂',
};

export function lockReasonLabel(code: string | null | undefined): string {
  if (!code) return '未知原因';
  return LOCK_REASON_LABELS[code] ?? code;
}

export const COMMAND_CATEGORY_LABELS: Record<string, string> = {
  permanent_delete: '永久删除 / 破坏性清理',
  payment_or_account: '付款 / 账户敏感操作',
  install_or_software: '安装 / 卸载软件',
  autostart_or_system: '自启动 / 系统级配置变更',
  credential_or_secret: '凭据 / 密钥访问或外传',
  obfuscated_or_encoded: '混淆 / 编码执行（可疑）',
  self_tamper: '触碰闲思自身文件或服务',
  network_exfil: '可疑网络外传或远程脚本执行',
};

export function commandCategoryLabel(code: string): string {
  return COMMAND_CATEGORY_LABELS[code] ?? code;
}

export const SHELL_LABELS: Record<string, string> = {
  powershell: 'Windows PowerShell 5.1',
  PowerShell: 'Windows PowerShell 5.1',
  cmd: 'Cmd（命令提示符）',
  Cmd: 'Cmd（命令提示符）',
  bash: 'Git Bash',
  Bash: 'Git Bash',
};

export function shellLabel(shell: string | undefined): string {
  if (!shell) return '—';
  return SHELL_LABELS[shell] ?? shell;
}

export const _M75_FORMAT_MARKER: Record<string, never> = {
};

/** 把 note（例如 `beyond_zone:zone_denied; semantic_review_flagged`）拆成代码列表。 */
export function splitNote(note: string | null): string[] {
  if (!note) return [];
  return note
    .split(/[;,]\s*/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function escalationReasonLabel(code: string): string {
  const bare = code.startsWith('beyond_zone:') ? code.slice('beyond_zone:'.length) : code;
  const prefix = code.startsWith('beyond_zone:') ? '越权：' : '';
  return prefix + (ESCALATION_REASONS[bare] ?? bare);
}

export const TOOL_LABELS: Record<string, string> = {
  move: '移动',
  write_text: '改写文件',
  create_new_file: '新建文件',
  create_dir: '新建目录',
  read_text: '读取文件内容',
  list_dir: '列出目录',
  stat: '查看元数据',
  request_delete_file: '申请删除',
  run_command: '运行命令',
  'bili.video.publish': 'B 站视频投稿发布',
  bili_upload_video: 'B 站视频投稿发布',
};

export function toolLabel(tool: string): string {
  return TOOL_LABELS[tool] ?? tool;
}

/** 后果代码（Guard `DisplaySanitizer.ClassifyConsequences`）。 */
export const CONSEQUENCE_LABELS: Record<string, string> = {
  into_free_zone: '移进自由区：之后它可以不经确认删除（删除前会快照，快照保留 7 天）',
  autostart_location: '目标是常见的自启动位置（启动目录、PowerShell 配置文件等），开机或打开终端时会自动运行',
  creates_executable: '结果是可执行文件或脚本（.cmd、.ps1、.exe 等）',
  overwrites_existing: '会覆盖已有内容',
  modifies_non_free_file: '改的是自由区以外的文件',
  exceeds_snapshot_limit: '文件超过快照上限，改写前不会快照',
  reads_forbidden_zone: '读取禁区里的内容：读到的内容会发给云端模型',
};

/** 这些后果需要醒目提示。 */
export const SEVERE_CONSEQUENCES: ReadonlySet<string> = new Set([
  'autostart_location',
  'creates_executable',
  'exceeds_snapshot_limit',
  'reads_forbidden_zone',
]);

export function consequenceLabel(code: string): string {
  return CONSEQUENCE_LABELS[code] ?? code;
}

export const WRITE_MODE_LABELS: Record<string, string> = {
  overwrite: '覆盖整个文件',
  append: '追加到末尾',
  create_new: '新建（目标已存在就失败）',
};

export const SNAPSHOT_LABELS: Record<string, string> = {
  will_snapshot: '改写前会快照，可以恢复',
  skipped_above_limit: '超过快照上限，不快照（自由区），改了就恢复不了',
  snapshot_required: '超过快照上限，又不在自由区：必须快照，按现在的设置执行会失败',
};

export const SNAPSHOT_POLICY_LABELS: Record<string, string> = {
  free_zone_purge_after_retention: '自由区：快照到期后清除',
  non_free_recycled_after_retention: '自由区以外：快照到期后移进回收站',
};

export function labelOr(map: Record<string, string>, code: string | null | undefined): string {
  if (code == null) return '—';
  return map[code] ?? code;
}

export const CYCLE_STATUS_LABELS: Record<CycleStatus, string> = {
  running: '进行中',
  completed: '完成',
  interrupted: '中断',
  yielded: '让路暂存',
  failed: '失败',
};

export const WAKE_SOURCE_LABELS: Record<WakeSource, string> = {
  alarm: '闹钟',
  user_command: '你的指令',
  boot: '开机',
  resume: '从睡眠恢复',
};

export const PHASE_LABELS: Record<CyclePhase, string> = {
  wake: '唤醒',
  snapshot: '快照',
  recall: '回忆',
  decide: '决定',
  act: '行动',
  reply: '回复',
  reflect: '反思',
  commit: '提交',
  set_alarm: '定闹钟',
  sleep: '睡觉',
};

export const TIER_LABELS: Record<ModelTierName, string> = {
  triage: 'triage（分诊，便宜快）',
  main: 'main（主力）',
  deep: 'deep（深度）',
};

export const THINKING_EFFORT_LABELS: Record<ThinkingEffort, string> = {
  default: '默认（交由模型决定）',
  none: '关闭思考（none）',
  low: '轻度思考（low）',
  medium: '中等思考（medium）',
  high: '深度思考（high）',
};

export const THRESHOLD_LABELS: Record<SpendThresholdName, string> = {
  daily: '单日上限',
  monthly: '单月上限',
  hourly: '1 小时飙升熔断',
};

export const BREAKER_LABELS: Record<string, string> = {
  delete_flood: '删除申请过多（1 小时内）',
  repeated_error: '重复出错',
};

export function yuan(n: number): string {
  return '¥' + n.toFixed(2);
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const p = (x: number) => String(x).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** 剩余时间：`1:59:59`（超过一天显示 `2 天 3:04:05`）。负数按 0。 */
export function formatRemaining(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000));
  const days = Math.floor(total / 86400);
  const h = Math.floor((total % 86400) / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  const p = (x: number) => String(x).padStart(2, '0');
  const hms = `${h}:${p(m)}:${p(s)}`;
  return days > 0 ? `${days} 天 ${hms}` : hms;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}
