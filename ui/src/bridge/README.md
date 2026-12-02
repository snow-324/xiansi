# 控制台桥接层说明（契约版本 1）

给之后实现 Shell 一侧（C#）的人看。类型定义以 [`contract.ts`](./contract.ts) 为准，这里讲传输、校验规则、每个方法映射到哪里，以及 Shell 要补什么。决策见 `docs/adr/ADR-040-控制台桥接层契约.md` 与 `docs/adr/ADR-041-暂停模式照常执行指令与控制台桥接线路.md`。

> **M4 桥接实现状态（2026-12-02）**：Shell（`ConsoleWindow` / `ConsoleBridge` / `BridgeValidator` / `ShellHost`）、Supervisor（`Orchestrator` / `SupervisorState`）与 Core（`CoreHost` / `CoreRequestHandler` / `CoreRuntime`）均已实现。32 个契约方法中 31 个已完整接入并附对抗测试与端到端测试；`models.set_reviewer` 与 Guard `status.breakers` 列表（需改 Guard，等待「审查出锁」合并）暂缓至下一轮，当前 `models.set_reviewer` 返回明确错误码 `not_available_yet`，熔断列表在 `breaker == true` 时按第 3.4 节回退列出两个熔断名。详见 `docs/handoff/M4-桥接.md`。

## 1. 传输

| 方向 | React 一侧 | Shell 一侧（WebView2） |
|---|---|---|
| 请求 | `window.chrome.webview.postMessage(请求对象)` | `CoreWebView2.WebMessageReceived`，用 `e.WebMessageAsJson` 读 |
| 响应、事件 | `window.chrome.webview.addEventListener('message', e => e.data)` | `CoreWebView2.PostWebMessageAsJson(json)` |

信封（全部带 `v: 1`）：

```jsonc
// React → Shell
{ "v": 1, "kind": "request", "id": 7, "method": "cards.confirm", "params": { "card_id": "D-01" } }
// Shell → React：成功 / 失败
{ "v": 1, "kind": "response", "id": 7, "ok": true,  "result": { ... } }
{ "v": 1, "kind": "response", "id": 7, "ok": false, "error": { "code": "invalid_transition", "message": "..." } }
// Shell → React：推送
{ "v": 1, "kind": "event", "event": "cards.changed", "data": { "reason": "new", "card_ids": ["D-02"], "batch_id": "B-1" } }
```

- `id` 由 React 分配，正整数、单调递增，Shell 原样带回。React 15 秒没收到响应就按 `timeout` 报错。
- 单条消息上限 1 MB（与审批管道单帧一致）。
- React 丢弃一切格式不对的消息（版本、`kind`、`id` 对不上，事件名不在白名单里）。

## 2. Shell 必须做的校验

1. **来源**：只处理 `e.Source` 以控制台虚拟主机开头的消息（建议 `https://console.xiansi.example/`，用 `SetVirtualHostNameToFolderMapping` 映射到 `ui/dist`，`CoreWebView2HostResourceAccessKind.Deny`）。
2. **导航**：`NavigationStarting` 里拒绝所有不在虚拟主机下的地址；`NewWindowRequested` 一律 `Handled = true` 不开窗。关闭 `AreHostObjectsAllowed`、`AreDefaultContextMenusEnabled`，发布版关闭 `AreDevToolsEnabled`。
3. **白名单**：`method` 必须在 `METHOD_NAMES` 里（32 个）；`params` 按 `contract.ts` 严格校验类型、必填项、长度和取值范围，**不允许多余字段**。不认识的方法回 `unknown_method`，参数不对回 `invalid_params`。
4. **原样转发**：标 `[Guard]` 的方法把 `params` 原样交给审批管道的同名方法，Guard 的结果原样放进 `result`；Guard 拒绝时把 Guard 的 `code` 放进 `error.code`。
5. **不外泄**：任何结果、事件里都不能出现令牌、管道名、Key（包括加密后的密文）。
6. **不要在 Shell 里净化或改写卡片文字**：控制台自己会把双向控制符、零宽字符、控制字符显示成标记；Shell 改写反而会让你看到的和 Guard 记录的不一致。

## 3. 方法映射

### 3.1 直接转发给 Guard 审批管道（`ApprovalPipeClient.CallAsync`）

| 契约方法 | 审批管道方法 | 备注 |
|---|---|---|
| `mode.get` | `mode.get` | |
| `mode.set` | `mode.set` | `{mode:"sandbox"}`；`{mode:"full_access", hours?: 1–168}`，不带 `hours` = 一直开着 |
| `cards.list` | `cards.list` | 控制台用 `{limit: 500}` 取全部，自己分组 |
| `cards.confirm` | `cards.confirm` | `permanent: true` 时结果里有 `confirm_nonce` |
| `cards.confirm_permanent` | `cards.confirm_permanent` | |
| `cards.cancel_permanent` | `cards.cancel_permanent` | |
| `cards.reject` | `cards.reject` | |
| `cards.restore` | `cards.restore` | 只对预隔离的卡片有效 |
| `batches.confirm_all` | `batches.confirm_all` | **必须带 `card_ids`**（RT-05）；Guard 只执行其中仍在批次、仍待确认的删除卡片 |
| `batches.reject_all` | `batches.reject_all` | 控制台总是带 `card_ids` |
| `decisions.list` | `decisions.list` | |
| `tickets.create` | `tickets.create` | 控制台只发 `source: "console"` |
| `tickets.revoke` | `tickets.revoke` | |
| `alerts.list` | `alerts.list` | |
| `alerts.ack` | `alerts.ack` | |
| `breakers.reset` | `breakers.reset` | `name`: `delete_flood` / `repeated_error` |
| `integrity.verify` | `integrity.verify` | |
| `integrity.accept` | `integrity.accept` | |
| `settings.set_pre_quarantine` | `settings.set_pre_quarantine` | |

审批管道里另有 `rules.create/list/disable`、`maintenance.run`、`status`：控制台 M4 没用到（规则管理在 M8 完整界面），Shell 的白名单**不要**放进这几个。

### 3.2 由 `ShellHost` 实现

| 契约方法 | 实现 |
|---|---|
| `emergency.stop` | `ShellHost.EmergencyStopAsync()`，结果 `{guard_ok, core_notified}`（来自 `EmergencyResult`）。**不要**加确认框 |
| `emergency.resume` | `ShellHost.ResumeAsync()`，同上。Guard 仍停在沙箱 |
| `command.send` | `ShellHost.SendUserCommand(text)`；带 `ticket_id` 时要把票据号随 `user_command` 线路消息一起交给 Core（见 4.2）。结果 `{command_id, accepted}` |
| `overview.get` | Shell 汇总，见 3.4 |

### 3.3 经 Supervisor 转发给 Core（M4 时 Core 还没有对应的线路消息）

| 契约方法 | Core 一侧 |
|---|---|
| `activity.set` | 现有线路消息 `set_mode {mode}`（`Wire.SetMode`），把 `full_autonomous / steward_only / respond_only / paused` 换成 C# 枚举名 `FullAutonomous / StewardOnly / RespondOnly / Paused` |
| `journal.list` | 新增。从 `core.db` 的周期和步骤表读，`status`、`limit`、`before`（cycle_id）分页 |
| `spend.get` | 新增。`BudgetController.GetSnapshot()`，按 `contract.ts` 的 `SpendStatus` 换算：`breached_thresholds` 的 `daily_limit/monthly_limit/hourly_spike` → `daily/monthly/hourly` |
| `spend.set_limits` | 新增。`BudgetController.UpdateConfig()` 并写回 `llm.json` |
| `spend.grant_override` | 新增。`BudgetController.GrantTemporaryOverride(reason, hours → TimeSpan, extra_cny)` |
| `spend.revoke_override` | 新增。`BudgetController.RevokeTemporaryOverride()` |
| `models.get` | 新增。读 `LlmRouterConfig`，三档按 `TriageEndpointId / MainEndpointId / DeepEndpointId` 展开成 `tiers`；`key_status` 由 `EncryptedApiKey`（`stored`）/`ApiKeyEnvVar`（`env`）推出。**绝不返回 `EncryptedApiKey`** |
| `models.set` | 新增。`key.action = set` 时用 `DpapiSecretProtector` 加密后落盘，明文用完即丢、不写日志；`keep` 保留原值；`env` 只存变量名；`clear` 两者都清。`config: null` 清空这一档 |
| `models.set_reviewer` | 新增。Guard 审查模型用哪一档（`off` = 不配置）。需要和 Guard 的 `LlmSemanticReviewer` 配置打通 |

这些消息要有请求 id 和响应，建议在 `Wire` 里加一对 `core_request {id, method, params}` / `core_response {id, ok, result|error}`，由 Supervisor 透传，Shell 负责超时。

### 3.4 `overview.get` 的来源

| 字段 | 来源 |
|---|---|
| `life.state`、`life.game_process` | `ShellView.Tray`、`ShellView.GameProcess`（来自 Core 的 `core_status`） |
| `life.safe_mode_reason` | Supervisor 的 `status {safe_mode}` 目前没有原因字段，需要补 |
| `activity_mode` | `core_status` 的 `mode` |
| `next_alarm` | `core_status` 的 `next_wake`；**理由**目前没有，需要 Core 在 `core_status` 里加 `next_wake_reason` |
| `permission` | Guard `mode.get` |
| `breakers` | Guard `status` 只有 `breaker: bool`，没有名字和时间。建议 Guard 的 `status` 补 `breakers: [{name, tripped_at, detail}]`；补之前，`breaker = true` 时 Shell 把两个名字都列出（`tripped_at`、`detail` 为 null），复位两个都安全 |
| `spend` | 同 `spend.get` |
| `pending.delete`、`pending.escalation` | Guard `status.pending_cards` 只有总数；Shell 用 `cards.list` 按 `kind` 分别数 |
| `alerts` | Guard `alerts.list` |
| `connections.guard`、`connections.security_alert` | `ShellView.GuardConnected`、`ShellView.SecurityAlert` |
| `connections.core` | 安全模式或 Core 不在时为 false |
| `reviewer_configured`、`pre_quarantine` | Guard `status` |

## 4. 事件（Shell 主动推送）

| 事件 | 什么时候推 |
|---|---|
| `overview.changed` | `ShellHost.ViewChanged`、任何改状态的方法调用之后、以及每 5 秒轮询一次 Guard `status` 有变化时。推完整的 `Overview` |
| `cards.changed` | 轮询发现 `pending_cards` 变了，或者调用了卡片 / 批次方法之后。`reason: "new"` 时尽量带上新卡片号和批次号 |
| `alert.raised` | 轮询发现新告警 |
| `notice` | `ShellHost.Notice` |
| `journal.appended` | Core 写完一个周期或一步时（需要 Core 推送） |

### 4.1 关于 RT-05 的分工
「你看过哪些卡片」只有界面知道，所以由控制台决定 `card_ids`：你打开卡片页时已经在列表里的卡片，加上你在提示里点了「我已看过」的卡片。之后才加进来的卡片会用虚线框标出，不进批量请求。Shell 和 Guard 一侧的保证是：只执行 `card_ids` 里仍在该批次、仍待确认的删除卡片；越权卡片永远不参与批量确认。

### 4.2 删除指令
控制台勾选「删除指令」时先调 `tickets.create {source:"console", text}`，再调 `command.send {text, ticket_id}`。Core 执行删除时引用这个票据号。现在的 `user_command` 线路消息只有 `id`、`text`，需要加 `ticket_id`。

## 5. 卡片字段

`Card` 与 Guard `CardRow.ToJson()`（M1 修复轮之后，`src/Xiansi.Guard/Engine/Deletion.cs`）完全一致；`action` 是 `Escalation.BuildActionSummary()` 的输出。Guard 已经对路径和理由做了转义（`DisplaySanitizer`），但**没有**处理 `action.content_preview`。控制台对全部不可信字段统一再做一次可见化，不依赖 Guard 做过。

## 6. 开发与测试

```powershell
npm run dev            # 模拟桥接，http://127.0.0.1:5173/?scenario=breaker
npm run build:demo     # 审阅用：带模拟桥接的产物，套用正式的严格 CSP
npm run preview:demo   # http://127.0.0.1:4174/
```
场景名见 `scenarios.ts` 的 `SCENARIOS`。模拟实现 `mock.ts` 按 `CardMachine`、`ModeMachine`、`ApBatchConfirm` 和 `BudgetController` 的规则写，Shell 一侧可以拿它对照行为。
