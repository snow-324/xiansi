import type { Cycle, CyclePhase, CycleStep } from './bridge/contract';

const FALLBACK_REPLY_PHASES: ReadonlySet<CyclePhase> = new Set(['commit', 'reflect', 'decide']);

/**
 * 清理模型回复或周期步骤文本：
 * - 跳过 `llm_tool_loop` 占位行；
 * - 去掉尾部单独成行的 `SLEEP` 标记与多余空行。
 */
export function cleanReplyText(raw: string): string {
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const filtered = lines.filter((line) => line.trim().toLowerCase() !== 'llm_tool_loop');

  while (filtered.length > 0) {
    const tail = filtered[filtered.length - 1]!.trim();
    if (tail === '' || tail.toUpperCase() === 'SLEEP') {
      filtered.pop();
    } else {
      break;
    }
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
