# 交接：流式逐字输出 + 通用思考链 + Guard 中文不转义 + 主页 P2 极简流式重构

- 分支：`feat/stream-p2-thinking`
- 工作树：`D:\ai work\xiansi-stream-p2-thinking`
- 基线提交：`c54fbf8`

## 做了什么

### 1. 彻底消除 Guard 与 Core 工具输出中的 `\uXXXX` 中文与符号转义
- `src/Xiansi.Guard/Engine/GuardEngine.cs`：新增 `GuardEngine.RelaxedJsonOptions`（`JavaScriptEncoder.UnsafeRelaxedJsonEscaping`）与 `ToolOutcome.ToJsonString()`。
- `src/Xiansi.Guard/Channels/GuardChannels.cs`、`src/Xiansi.Guard/Engine/Pipeline.cs`、`Escalation.cs`、`BilibiliEngine.cs`、`AuditAndRuleApprovals.cs`：MCP 工具返回、审批帧、意图载荷、卡片结果与审计摘要统一改用 `RelaxedJsonOptions`，中文路径与 `+00:00` 时间戳清晰可读，不破坏现有契约与审计哈希链。
- `src/Xiansi.Common/Protocol/Wire.cs`、`src/Xiansi.Core/Cycles/Cycles.cs`、`src/Xiansi.Core/Brain/CardTracker.cs`、`src/Xiansi.Shell/Bridge/ConsoleBridge.cs`：线路协议、周期检查点、卡片跟踪结果与桥接推送/响应统一使用 `Wire.RelaxedJsonOptions`。

### 2. 后端真流式（SSE）+ 通用思考链（兼容 DeepSeek & Gemini）+ `cycle.stream` 实时 IPC
- `src/Xiansi.Llm/LlmStreaming.cs` & `src/Xiansi.Llm/LlmRouter.cs`：
  - 新增 `LlmRouter.CompleteStreamingAsync(...)` 与 `OpenAiCompatibleStreamClient`，支持真实 SSE（`text/event-stream`）逐块解析，同时平滑兼容返回单包 JSON 的端点/测试替身。
  - 统一透出思考链增量（`LlmStreamChunkKind.Reasoning`）与正文增量（`LlmStreamChunkKind.Text`）：兼容 DeepSeek `delta.reasoning_content`、OpenAI 兼容 `delta.reasoning` / `delta.thinking` / `delta.thought`、Gemini 原生 `candidates[].content.parts[].thought=true` 及 `extra_content.google.thought`，以及 Anthropic `TextReasoningContent`，后续切 Gemini 零改造。
  - 完整支持流式多块 `tool_calls` 拼装与 `usage` / `usageMetadata` 账本计费。
- `src/Xiansi.Core/Cycles/CycleStream.cs`：新增 `CycleStreamPacket`、`CycleStreamThrottler`（50ms 时间窗 + 256 字符聚合 + ≤4096 字符单帧分块，遇类型切换或工具/结束事件立即冲刷以保证严格因果顺序）与 `ToolHumanizer`（工具调用人话摘要，避免向前端表面倾倒完整原始 JSON）。
- 全链路打通 `cycle.stream` 事件：`BrainDecider` → `CoreHost`（`Wire.CycleStream`）→ `Supervisor/Orchestrator` → `ShellHost` → `ConsoleBridge` → WebView2 前端；同时将 `REASONING` 持久化进 `cycle_log` 并在 `journal.list` 中带 `step_kind`（`reasoning` / `thought` / `tool`），页面刷新后历史记录同样完整可读。

### 3. 前端动态页重构为 P2（Codex 极简流式穿插风格）
- `ui/src/bridge/contract.ts`：新增 `CycleStreamEvent`、`'cycle.stream'` 事件与 `CycleStep.step_kind`。
- `ui/src/conversation.ts`：新增 `applyCycleStreamEvent`、`extractLiveStreamingReply`、`isInternalProcessStep`、`humanizeToolAction`、`summarizeToolGroup`、`buildCycleProcessItems`、`formatProcessSummaryLine`。
- `ui/src/pages/OverviewPage.tsx`：
  - **严格「上过程、下回复」**：过程区永远在最终回复之上；运行中默认展开实时流式滚动，完成后自动折叠为顶部清爽一行摘要（如 `已用时 42 秒 · 思考 3 次 · 调用 6 次工具`）。
  - **隐藏内部机器调试日志**：主页不再展示 `source=Boot`、`mode=llm`、`llm_tool_loop`、`recalled=5`、`pending_alarms=1` 等调试行（原样保留在「思考日志」页供排错）。
  - **工具调用极简人话合并 + 按需展开**：连续工具调用合并成一行自然人话摘要（如 `读取 闲思运维手册.md，列出 1 个目录，检查安全状态`），点开看单行清单，点单条才展开参数/返回结果与卡片号。
  - **思考链与阶段性话语穿插**：DeepSeek/Gemini 思考链在浅色可折叠「思考」块中实时流式展示；工具间短句自然穿插；最下方最终回复由 `SafeMarkdown` 实时逐字流式渲染。

## 新增与更新的测试
- `tests/Xiansi.Guard.Tests/GuardRelaxedJsonTests.cs`：验证 `ToolOutcome` 与 `GuardEngine`（`stat` / `read_text` 中文路径）输出零 `\uXXXX` / `\u002B` 转义，且 `integrity.verify` 审计链完好。
- `tests/Xiansi.M3.Tests/LlmStreamingTests.cs`：覆盖 DeepSeek `reasoning_content` SSE、Gemini 原生与兼容思考链 SSE、OpenAI-compat 流式 `tool_calls` 拼装，以及 `CycleStreamThrottler` 节流与因果顺序。
- `tests/Xiansi.Shell.Tests/ConsoleBridgeTests.cs`：验证 `cycle.stream` 经 `ConsoleBridge` 透传且中文不转义。
- `ui/src/conversation.test.ts` & `ui/src/pages/OverviewPage.test.tsx`：验证 P2 上过程下回复 DOM 顺序、调试行过滤、连续工具人话合并与按需展开、完成后自动折叠与 `cycle.stream` 实时流式渲染。

## 没做什么 / 已知问题
- 尚未执行 `git commit` / `git push`（按 `AGENTS.md` 规则，提交前先向用户确认）。
- 工作树 `ui/node_modules` 通过目录联接复用主仓 `D:\ai work\闲思\ui\node_modules`（已被 `.gitignore` 忽略，不污染工作树）。

## 下一步
- 如验收满意，确认后提交 `feat/stream-p2-thinking` 分支并推送/发起 PR。
