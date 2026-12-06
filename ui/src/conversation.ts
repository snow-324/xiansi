import type { Cycle, CyclePhase, CycleStep } from './bridge/contract';

const FALLBACK_REPLY_PHASES: ReadonlySet<CyclePhase> = new Set(['commit', 'reflect', 'decide']);

const PHASE_PROGRESS_LABELS: Record<CyclePhase, string> = {
  wake: '已唤醒，正在准备上下文…',
  snapshot: '正在检查 Guard 状态…',
  recall: '正在检索相关记忆…',
  decide: '正在思考并规划下一步…',
  act: '正在调用工具并执行操作…',
  reply: '正在整理回复内容…',
  reflect: '正在复盘本轮结果…',
  commit: '正在保存本轮记忆与记录…',
  set_alarm: '正在定闹钟…',
  sleep: '正在收尾并准备休息…',
};

function isInternalLogLine(rawLine: string): boolean {
  const trimmed = rawLine.trim();
  if (!trimmed) return false;
  const lower = trimmed.toLowerCase();
  if (lower === 'llm_tool_loop' || lower === 'sleep') return true;
  if (/^episode_saved\b/i.test(trimmed)) return true;
  if (/\btainted\s*=/i.test(trimmed)) return true;
  if (/^mode\s*=\s*(llm|rule_engine)\b/i.test(trimmed)) return true;
  if (/^(source|game|recalled|tools)\s*=/i.test(trimmed)) return true;
  if (/^(alarm\s+#\d+|alarm_rejected:|stub:|rule_engine:|light_only:)/i.test(trimmed)) return true;
  return false;
}

/**
 * 清理模型回复或周期步骤文本：
 * - 过滤 `episode_saved`、`llm_tool_loop`、`SLEEP`、`tainted=` 等内部日志/状态行；
 * - 去掉首尾多余空行。
 */
export function cleanReplyText(raw: string): string {
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const filtered = lines.filter((line) => !isInternalLogLine(line));

  while (filtered.length > 0 && filtered[filtered.length - 1]!.trim() === '') {
    filtered.pop();
  }

  while (filtered.length > 0 && filtered[0]!.trim() === '') {
    filtered.shift();
  }

  return filtered.join('\n').trim();
}

export interface ExtractedReply {
  text: string;
  at: string;
  isReplyPhase: boolean;
}

/**
 * 从单个认知周期提取对用户展示的回复正文：
 * 1. 优先取 `phase === 'reply'` 的步骤（过滤尾部 `SLEEP` 与 `llm_tool_loop`）；
 * 2. 若无有效 `reply` 步骤，再倒序从 `commit` / `reflect` / `decide` 提取可读摘要作为兜底。
 */
export function extractCycleReply(cycle: Cycle): ExtractedReply | null {
  const replySteps = cycle.steps
    .filter((st) => st.phase === 'reply')
    .map((st) => ({ text: cleanReplyText(st.summary), at: st.at }))
    .filter((st) => st.text.length > 0);

  if (replySteps.length > 0) {
    const last = replySteps[replySteps.length - 1]!;
    return {
      text: replySteps.map((st) => st.text).join('\n\n'),
      at: last.at,
      isReplyPhase: true,
    };
  }

  // 运行中尚未产生正式 reply 前，绝不拿中间 decide 思考步骤冒充最终回复正文
  if (cycle.status === 'running') {
    return null;
  }

  for (let i = cycle.steps.length - 1; i >= 0; i -= 1) {
    const st = cycle.steps[i]!;
    if (!FALLBACK_REPLY_PHASES.has(st.phase)) continue;
    const cleaned = cleanReplyText(st.summary);
    if (cleaned.length > 0) {
      return {
        text: cleaned,
        at: st.at,
        isReplyPhase: false,
      };
    }
  }

  return null;
}

export interface ConversationTurn {
  cycleId: string;
  wakeSource: Cycle['wake_source'];
  userText: string | null;
  replyText: string | null;
  replyIsModelReply: boolean;
  startedAt: string;
  endedAt: string | null;
  replyAt: string | null;
  status: Cycle['status'];
  toolCalls: number;
  costCny: number;
  steps: CycleStep[];
  alarmSet: Cycle['alarm_set'];
}

function toTurn(c: Cycle): ConversationTurn {
  const reply = extractCycleReply(c);
  const hasReplyPhase = reply?.isReplyPhase === true;
  return {
    cycleId: c.cycle_id,
    wakeSource: c.wake_source,
    userText: c.wake_detail,
    replyText: reply?.text ?? null,
    replyIsModelReply: hasReplyPhase,
    startedAt: c.started_at,
    endedAt: c.ended_at,
    replyAt: reply?.at ?? c.ended_at,
    status: c.status,
    toolCalls: c.tool_calls,
    costCny: c.cost_cny,
    steps: c.steps,
    alarmSet: c.alarm_set,
  };
}

/**
 * 将 `journal.list` 返回的周期列表（新到旧）转为按时间正序排列的「对话与回复」条目。
 * 保留所有 `user_command` 周期，以及包含明确 `phase === 'reply'` 正文的周期。
 */
export function buildConversationTurns(cycles: readonly Cycle[], maxTurns = 12): ConversationTurn[] {
  const relevant: ConversationTurn[] = [];
  for (const c of cycles) {
    const turn = toTurn(c);
    if (c.wake_source !== 'user_command' && !turn.replyIsModelReply) continue;
    relevant.push(turn);
    if (relevant.length >= maxTurns) break;
  }
  return relevant.reverse();
}

/**
 * 将 `journal.list` 返回的近期认知周期（新到旧）转为按时间正序排列的主页「动态」条目：
 * 纳入全部自主唤醒与用户指令周期，并保留完整 `steps` 以便在每条动态内折叠展开查看完整思考过程。
 */
export function buildActivityTimeline(cycles: readonly Cycle[], maxItems = 12): ConversationTurn[] {
  const relevant: ConversationTurn[] = [];
  for (const c of cycles) {
    relevant.push(toTurn(c));
    if (relevant.length >= maxItems) break;
  }
  return relevant.reverse();
}

export interface PendingCommandMatchInput {
  commandId: string | null;
  text: string;
  sentAt: string;
}

function hasCommandIdMarker(steps: readonly CycleStep[], commandId: string): boolean {
  const needle = `command_id=${commandId}`;
  for (const st of steps) {
    let idx = st.summary.indexOf(needle);
    while (idx !== -1) {
      const after = st.summary[idx + needle.length];
      if (after === undefined || /[\s;,\])}]/.test(after)) {
        return true;
      }
      idx = st.summary.indexOf(needle, idx + 1);
    }
  }
  return false;
}

/**
 * 在时间线中查找与当前待处理指令对应的认知周期：
 * 1. 优先精确匹配 `cycleId === commandId`；
 * 2. 其次匹配步骤摘要里的 `command_id=<id>` 标记（Core 真实运行期格式）；
 * 3. 最后按同文本 `user_command` + 发送时间窗兜底匹配。
 */
export function findMatchingTurnForPending(
  turns: readonly ConversationTurn[],
  pending: PendingCommandMatchInput | null | undefined,
): ConversationTurn | null {
  if (!pending) return null;
  if (pending.commandId) {
    for (let i = turns.length - 1; i >= 0; i -= 1) {
      const t = turns[i]!;
      if (t.cycleId === pending.commandId) return t;
    }
    for (let i = turns.length - 1; i >= 0; i -= 1) {
      const t = turns[i]!;
      if (hasCommandIdMarker(t.steps, pending.commandId)) return t;
    }
  }

  const pendingText = pending.text.trim();
  const sentMs = Date.parse(pending.sentAt);
  if (pendingText && !Number.isNaN(sentMs)) {
    for (let i = turns.length - 1; i >= 0; i -= 1) {
      const t = turns[i]!;
      if (t.wakeSource !== 'user_command') continue;
      if ((t.userText ?? '').trim() !== pendingText) continue;
      const startedMs = Date.parse(t.startedAt);
      if (!Number.isNaN(startedMs) && startedMs >= sentMs - 5_000) {
        return t;
      }
    }
  }

  return null;
}

/**
 * 根据进行中周期的最新步骤/工具调用，提炼实时展示给用户的思考进度文案。
 */
export function describeCycleProgress(
  steps: readonly CycleStep[],
  toolLabelFn?: (tool: string) => string,
): string | null {
  if (steps.length === 0) return null;
  const last = steps[steps.length - 1]!;
  if (last.tool_call) {
    const label = toolLabelFn ? toolLabelFn(last.tool_call.tool) : last.tool_call.tool;
    return `正在执行：${label}…`;
  }
  return PHASE_PROGRESS_LABELS[last.phase] ?? '闲思正在思考并处理中…';
}

export interface TimelineAlarmInfo {
  at: string;
  reason: string;
  set_at?: string | null;
  cycle_id?: string | null;
}

export type TimelineItem =
  | { kind: 'turn'; turn: ConversationTurn }
  | { kind: 'alarm'; alarm: TimelineAlarmInfo; stampSource: string | null };

/**
 * 将时间正序的动态列表与当前活跃闹钟按「归属周期 / 真实设定时间 set_at」排入统一时间线：
 * - 若 `nextAlarm` 关联到时间线中某个周期 `cycle_id`，紧随该周期之后插入（左侧时间取 `set_at` 或该周期时间，绝不使用未来唤醒时间 `at`）；
 * - 若未命中 `cycle_id` 但有有效 `set_at`，按 `set_at` 与各周期开始时间插入对应位置，确保后续主人唤醒的回复出现在上一轮闹钟之后；
 * - 若既无命中的 `cycle_id` 也无 `set_at`，放在当前周期列表末尾。
 */
export function buildTimelineEntries(
  turns: readonly ConversationTurn[],
  nextAlarm: TimelineAlarmInfo | null | undefined,
): TimelineItem[] {
  const items: TimelineItem[] = turns.map((turn) => ({ kind: 'turn', turn }));
  if (!nextAlarm) {
    return items;
  }

  if (nextAlarm.cycle_id) {
    const ownerIdx = turns.findIndex((t) => t.cycleId === nextAlarm.cycle_id);
    if (ownerIdx >= 0) {
      const owner = turns[ownerIdx]!;
      const stampSource = nextAlarm.set_at || owner.endedAt || owner.replyAt || owner.startedAt;
      items.splice(ownerIdx + 1, 0, { kind: 'alarm', alarm: nextAlarm, stampSource });
      return items;
    }
  }

  if (nextAlarm.set_at) {
    const setMs = Date.parse(nextAlarm.set_at);
    if (!Number.isNaN(setMs)) {
      let insertAt = items.length;
      for (let i = 0; i < turns.length; i += 1) {
        const turnMs = Date.parse(turns[i]!.startedAt);
        if (!Number.isNaN(turnMs) && turnMs > setMs) {
          insertAt = i;
          break;
        }
      }
      items.splice(insertAt, 0, { kind: 'alarm', alarm: nextAlarm, stampSource: nextAlarm.set_at });
      return items;
    }
  }

  items.push({ kind: 'alarm', alarm: nextAlarm, stampSource: nextAlarm.set_at ?? null });
  return items;
}
