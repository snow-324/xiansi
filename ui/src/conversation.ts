import type { Cycle, CyclePhase, CycleStep, CycleStreamEvent } from './bridge/contract';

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

// ============================================================================ P2 极简流式穿插过程模型

export interface ProcessToolItem {
  id: string;
  tool: string;
  label: string;
  argsSummary: string;
  ok: boolean | null;
  resultCode: string;
  resultSummary?: string;
  cardId?: string;
  at?: string;
  running?: boolean;
}

export type ProcessItem =
  | { kind: 'reasoning'; id: string; text: string; streaming?: boolean }
  | { kind: 'thought'; id: string; text: string }
  | { kind: 'tool_group'; id: string; tools: ProcessToolItem[]; summary: string };

export interface LiveStreamEntry {
  kind: 'reasoning' | 'text' | 'tool';
  id: string;
  turn: number;
  text?: string;
  tool?: ProcessToolItem;
}

export interface LiveCycleStreamState {
  cycleId: string;
  entries: LiveStreamEntry[];
  done: boolean;
  lastSeq: number;
}

/**
 * 将单条 `cycle.stream` 实时增量事件归并到运行中周期的流式状态。
 * - `reasoning` 同轮次连续增量合并进同一个思考块；
 * - `text` 同轮次连续增量合并；若后续同轮次出现 `tool_start`，该段 `text` 自动留在工具调用之前作为阶段性话语；
 *   若后面没有工具调用，则作为最下方的实时流式最终回复渲染。
 */
export function applyCycleStreamEvent(
  prev: LiveCycleStreamState | undefined,
  ev: CycleStreamEvent,
  toolLabelFn?: (tool: string) => string,
): LiveCycleStreamState {
  const base: LiveCycleStreamState = prev ?? {
    cycleId: ev.cycle_id,
    entries: [],
    done: false,
    lastSeq: -1,
  };
  if (ev.seq > 0 && ev.seq <= base.lastSeq) {
    return base;
  }

  const turn = ev.turn ?? 0;
  const entries = base.entries.slice();

  if (ev.kind === 'done') {
    return { ...base, entries, done: true, lastSeq: Math.max(base.lastSeq, ev.seq) };
  }

  if (ev.kind === 'reasoning' && ev.delta) {
    const last = entries[entries.length - 1];
    if (last && last.kind === 'reasoning' && last.turn === turn) {
      entries[entries.length - 1] = { ...last, text: (last.text ?? '') + ev.delta };
    } else {
      entries.push({
        kind: 'reasoning',
        id: `live-r-${turn}-${entries.length}`,
        turn,
        text: ev.delta,
      });
    }
  } else if (ev.kind === 'text' && ev.delta) {
    const last = entries[entries.length - 1];
    if (last && last.kind === 'text' && last.turn === turn) {
      entries[entries.length - 1] = { ...last, text: (last.text ?? '') + ev.delta };
    } else {
      entries.push({
        kind: 'text',
        id: `live-t-${turn}-${entries.length}`,
        turn,
        text: ev.delta,
      });
    }
  } else if (ev.kind === 'tool_start' && ev.tool) {
    const label = ev.delta?.trim() || humanizeToolAction(ev.tool, ev.args_summary, toolLabelFn);
    entries.push({
      kind: 'tool',
      id: `live-tool-${turn}-${entries.length}`,
      turn,
      tool: {
        id: `live-tool-${turn}-${entries.length}`,
        tool: ev.tool,
        label,
        argsSummary: ev.args_summary ?? '',
        ok: null,
        resultCode: 'running',
        at: ev.at,
        running: true,
      },
    });
  } else if (ev.kind === 'tool_end' && ev.tool) {
    const label = ev.delta?.trim() || humanizeToolAction(ev.tool, ev.args_summary, toolLabelFn);
    // 优先匹配最近一个同名且仍在运行中的 tool_start
    let matchedIdx = -1;
    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const e = entries[i]!;
      if (e.kind === 'tool' && e.tool && e.tool.running && e.tool.tool === ev.tool) {
        matchedIdx = i;
        break;
      }
    }
    const completedTool: ProcessToolItem = {
      id: matchedIdx >= 0 ? entries[matchedIdx]!.id : `live-tool-${turn}-${entries.length}`,
      tool: ev.tool,
      label,
      argsSummary: ev.args_summary ?? (matchedIdx >= 0 ? entries[matchedIdx]!.tool!.argsSummary : ''),
      ok: ev.ok ?? true,
      resultCode: ev.result_code ?? (ev.ok === false ? 'error' : 'ok'),
      resultSummary: ev.result_summary,
      cardId: ev.card_id,
      at: ev.at,
      running: false,
    };
    if (matchedIdx >= 0) {
      entries[matchedIdx] = { ...entries[matchedIdx]!, tool: completedTool };
    } else {
      entries.push({ kind: 'tool', id: completedTool.id, turn, tool: completedTool });
    }
  }

  return {
    ...base,
    entries,
    lastSeq: Math.max(base.lastSeq, ev.seq),
  };
}

/** 从实时流式状态提取最下方正在逐字生成的最终回复正文（若最后一段是正文而非工具前短语）。 */
export function extractLiveStreamingReply(stream: LiveCycleStreamState | null | undefined): string | null {
  if (!stream || stream.entries.length === 0) return null;
  const last = stream.entries[stream.entries.length - 1]!;
  if (last.kind !== 'text') return null;
  const cleaned = cleanReplyText(last.text ?? '');
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * 判断某条日志步骤是否属于内部机器调试行（主页 P2 过程区隐藏，保留在「思考日志」页供排错）。
 */
export function isInternalProcessStep(step: CycleStep): boolean {
  if (step.tool_call) return false;
  if (step.step_kind === 'reasoning' || step.step_kind === 'thought') return false;
  if (step.phase === 'wake' || step.phase === 'snapshot' || step.phase === 'recall' || step.phase === 'reflect' || step.phase === 'commit' || step.phase === 'set_alarm' || step.phase === 'sleep' || step.phase === 'reply') {
    return true;
  }
  const trimmed = step.summary.trim();
  if (!trimmed) return true;
  if (isInternalLogLine(trimmed)) return true;
  if (/^(command_id|ticket_id|pending_alarms|active_projects|active_skills|external_channel|fallback|limit|delay_s|tools|from)=/i.test(trimmed)) {
    return true;
  }
  if (/\b(source|mode|scope|light_only|game|pending_alarms|recalled|tainted)=/i.test(trimmed)) {
    return true;
  }
  return false;
}

function extractShortTargetFromArgs(argsSummary: string | undefined): string {
  if (!argsSummary) return '';
  const trimmed = argsSummary.trim();
  if (!trimmed) return '';
  const keyMatch = /(?:path|source|destination|working_dir|file|name|title|card_id|bvid|url)\s*=\s*"?([^"\s;,]+)"?/i.exec(trimmed);
  const raw = keyMatch ? keyMatch[1]! : trimmed.replace(/^["']|["']$/g, '');
  if (!raw || raw.startsWith('{') || raw.startsWith('[')) return '';
  const clean = raw.replace(/[\\/]+$/, '');
  const parts = clean.split(/[\\/]/).filter(Boolean);
  const base = parts.length > 0 ? parts[parts.length - 1]! : clean;
  return base.length <= 36 ? base : `${base.slice(0, 36)}…`;
}

export function humanizeToolAction(
  tool: string,
  argsSummary?: string,
  toolLabelFn?: (tool: string) => string,
): string {
  const target = extractShortTargetFromArgs(argsSummary);
  switch (tool) {
    case 'guard_status':
      return '检查安全状态';
    case 'card_status':
      return target ? `检查卡片 ${target}` : '检查待确认卡片';
    case 'read_text':
    case 'read_file':
      return target ? `读取 ${target}` : '读取文件';
    case 'list_dir':
      return target ? `列出 ${target}` : '列出目录';
    case 'stat':
      return target ? `查看 ${target} 信息` : '查看文件信息';
    case 'write_text':
      return target ? `写入 ${target}` : '写入文件';
    case 'create_new_file':
      return target ? `新建 ${target}` : '新建文件';
    case 'create_dir':
      return target ? `新建目录 ${target}` : '新建目录';
    case 'move':
      return target ? `移动 ${target}` : '移动文件';
    case 'request_delete_file':
      return target ? `申请删除 ${target}` : '申请删除文件';
    case 'run_sandbox':
      return '执行沙箱命令';
    case 'run_command':
      return '执行命令';
    case 'browser_navigate':
      return target ? `访问 ${target}` : '打开网页';
    case 'browser_extract':
      return '提取网页内容';
    case 'browser_screenshot':
      return '截取网页画面';
    case 'browser_close':
      return '关闭浏览器';
    case 'vd_launch':
      return '启动虚拟桌面';
    case 'vd_snapshot':
      return '获取虚拟桌面画面';
    case 'vd_uia_tree':
      return '读取界面控件树';
    case 'vd_uia_action':
      return '执行界面操作';
    case 'vd_close':
      return '关闭虚拟桌面';
    case 'skill_load':
      return target ? `加载技能 ${target}` : '加载技能';
    case 'skill_propose':
      return target ? `提议技能 ${target}` : '提议新技能';
    case 'deliverable_propose':
      return target ? `提交成果 ${target}` : '提交成果交付';
    case 'bili_status':
    case 'bili.status':
      return '检查 B 站状态';
    case 'bili_get_video':
    case 'bili.get_video':
      return target ? `查看视频 ${target}` : '查看 B 站视频';
    case 'bili_read_feed':
    case 'bili.read_feed':
      return '读取 B 站动态';
    default: {
      const label = toolLabelFn ? toolLabelFn(tool) : tool;
      return target ? `${label} ${target}` : label;
    }
  }
}

/**
 * 将连续的工具调用合并为极简人话一行摘要，例如：
 * `读取 闲思运维手册.md，列出 1 个目录，检查安全状态`
 */
export function summarizeToolGroup(tools: readonly ProcessToolItem[]): string {
  if (tools.length === 0) return '';
  if (tools.length === 1) return tools[0]!.label;

  const phrases: string[] = [];
  let listDirCount = 0;
  let guardStatusSeen = false;
  let cardStatusCount = 0;

  for (const t of tools) {
    if (t.tool === 'list_dir') {
      listDirCount += 1;
      continue;
    }
    if (t.tool === 'guard_status') {
      guardStatusSeen = true;
      continue;
    }
    if (t.tool === 'card_status') {
      cardStatusCount += 1;
      continue;
    }
    if (!phrases.includes(t.label)) {
      phrases.push(t.label);
    }
  }

  if (listDirCount > 0) {
    phrases.push(`列出 ${listDirCount} 个目录`);
  }
  if (cardStatusCount > 0) {
    phrases.push(cardStatusCount === 1 ? '检查待确认卡片' : `检查 ${cardStatusCount} 张卡片`);
  }
  if (guardStatusSeen) {
    phrases.push('检查安全状态');
  }

  if (phrases.length <= 4) {
    return phrases.join('，');
  }
  return `${phrases.slice(0, 3).join('，')}等 ${tools.length} 项操作`;
}

function mergeToolsIntoProcessItems(
  raw: Array<
    | { kind: 'reasoning'; id: string; text: string; streaming?: boolean }
    | { kind: 'thought'; id: string; text: string }
    | { kind: 'tool'; tool: ProcessToolItem }
  >,
): ProcessItem[] {
  const out: ProcessItem[] = [];
  let pendingTools: ProcessToolItem[] = [];

  const flushTools = () => {
    if (pendingTools.length === 0) return;
    out.push({
      kind: 'tool_group',
      id: `tg-${pendingTools[0]!.id}`,
      tools: pendingTools,
      summary: summarizeToolGroup(pendingTools),
    });
    pendingTools = [];
  };

  for (const item of raw) {
    if (item.kind === 'tool') {
      pendingTools.push(item.tool);
    } else {
      flushTools();
      out.push(item);
    }
  }
  flushTools();
  return out;
}

/**
 * 构建 P2 极简流式穿插过程列表：
 * - 运行中且存在实时流式事件时，优先以实时流构建（思考链、阶段短语、工具组按真实时间穿插）；
 * - 否则从 `journal.list` 的持久化 `steps` 构建，彻底过滤所有内部机器调试行并合并连续工具调用。
 */
export function buildCycleProcessItems(
  steps: readonly CycleStep[],
  stream?: LiveCycleStreamState | null,
  toolLabelFn?: (tool: string) => string,
): ProcessItem[] {
  if (stream && stream.entries.length > 0) {
    const raw: Array<
      | { kind: 'reasoning'; id: string; text: string; streaming?: boolean }
      | { kind: 'thought'; id: string; text: string }
      | { kind: 'tool'; tool: ProcessToolItem }
    > = [];
    const lastIdx = stream.entries.length - 1;
    for (let i = 0; i < stream.entries.length; i += 1) {
      const e = stream.entries[i]!;
      if (e.kind === 'reasoning' && e.text?.trim()) {
        raw.push({
          kind: 'reasoning',
          id: e.id,
          text: e.text,
          streaming: !stream.done && i === lastIdx,
        });
      } else if (e.kind === 'text' && e.text?.trim()) {
        // 只有非末尾的正文块（即后面紧跟工具调用或下一轮思考）才属于过程区的阶段性话语
        if (i < lastIdx) {
          const cleaned = cleanReplyText(e.text);
          if (cleaned) {
            raw.push({ kind: 'thought', id: e.id, text: cleaned });
          }
        }
      } else if (e.kind === 'tool' && e.tool) {
        raw.push({ kind: 'tool', tool: e.tool });
      }
    }
    return mergeToolsIntoProcessItems(raw);
  }

  const raw: Array<
    | { kind: 'reasoning'; id: string; text: string; streaming?: boolean }
    | { kind: 'thought'; id: string; text: string }
    | { kind: 'tool'; tool: ProcessToolItem }
  > = [];

  for (let i = 0; i < steps.length; i += 1) {
    const st = steps[i]!;
    if (st.tool_call) {
      const tc = st.tool_call;
      raw.push({
        kind: 'tool',
        tool: {
          id: `step-tool-${i}`,
          tool: tc.tool,
          label: humanizeToolAction(tc.tool, tc.args_summary, toolLabelFn),
          argsSummary: tc.args_summary,
          ok: tc.ok,
          resultCode: tc.result_code,
          resultSummary: tc.result_summary,
          cardId: tc.card_id,
          at: st.at,
          running: false,
        },
      });
      continue;
    }

    if (isInternalProcessStep(st)) {
      continue;
    }

    const cleaned = cleanReplyText(st.summary);
    if (!cleaned) continue;

    if (st.step_kind === 'reasoning') {
      raw.push({ kind: 'reasoning', id: `step-r-${i}`, text: cleaned });
    } else {
      raw.push({ kind: 'thought', id: `step-t-${i}`, text: cleaned });
    }
  }

  return mergeToolsIntoProcessItems(raw);
}

/**
 * 生成 P2 顶部折叠摘要一行文案，例如：`已用时 42 秒 · 思考 3 次 · 调用 6 次工具`
 */
export function formatProcessSummaryLine(
  turn: Pick<ConversationTurn, 'startedAt' | 'endedAt' | 'status' | 'toolCalls'>,
  items: readonly ProcessItem[],
): string {
  const parts: string[] = [];

  if (turn.status === 'running') {
    parts.push('思考与执行中');
  } else {
    const startMs = Date.parse(turn.startedAt);
    const endMs = turn.endedAt ? Date.parse(turn.endedAt) : Number.NaN;
    if (!Number.isNaN(startMs) && !Number.isNaN(endMs) && endMs >= startMs) {
      const secs = Math.round((endMs - startMs) / 1000);
      if (secs < 1) {
        parts.push('已用时 < 1 秒');
      } else if (secs < 60) {
        parts.push(`已用时 ${secs} 秒`);
      } else {
        const mins = Math.floor(secs / 60);
        const rem = secs % 60;
        parts.push(rem > 0 ? `已用时 ${mins} 分 ${rem} 秒` : `已用时 ${mins} 分`);
      }
    }
  }

  let thinkCount = 0;
  let toolCount = 0;
  for (const item of items) {
    if (item.kind === 'reasoning' || item.kind === 'thought') {
      thinkCount += 1;
    } else if (item.kind === 'tool_group') {
      toolCount += item.tools.length;
    }
  }

  const effectiveTools = Math.max(toolCount, turn.toolCalls);
  if (thinkCount > 0) {
    parts.push(`思考 ${thinkCount} 次`);
  }
  if (effectiveTools > 0) {
    parts.push(`调用 ${effectiveTools} 次工具`);
  }

  return parts.length > 0 ? parts.join(' · ') : '执行过程';
}
