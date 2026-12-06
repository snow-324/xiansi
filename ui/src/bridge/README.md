# 控制台桥接层说明（契约版本 1）

给之后实现 Shell 一侧（C#）的人看。类型定义以 [`contract.ts`](./contract.ts) 为准，这里讲传输、校验规则、每个方法映射到哪里，以及 Shell 要补什么。决策见 `docs/adr/ADR-040-控制台桥接层契约.md` 与 `docs/adr/ADR-041-暂停模式照常执行指令与控制台桥接线路.md`。

> **M4 桥接实现状态（2026-12-02）**：Shell（`ConsoleWindow` / `ConsoleBridge` / `BridgeValidator` / `ShellHost`）、Supervisor（`Orchestrator` / `SupervisorState`）与 Core（`CoreHost` / `CoreRequestHandler` / `CoreRuntime`）均已实现，当时 32 个方法中 31 个已接入，详见 `docs/handoff/M4-桥接.md`。
>
> **M4 收尾的契约变化（2026-12-02，简报 `docs/briefs/M4-收尾.md`「对接契约」）**：
> 1. 删除 `models.set_reviewer`（从大脑三档里挑一档，已作废），新增 `reviewer.get` / `reviewer.set`：审查模型是 Guard 自己的一套**独立**接口配置，Shell 原样转给 Guard 审批管道的同名方法。方法总数 32 → **33**。
> 2. 熔断列表 `breakers[]` 每项是 `{name, tripped_at, reason}`，字段名用 Guard 的 `reason`（原来的 `detail` 作废），Shell 把 Guard `status.breakers` 原样放进 `overview.get`。
> 3. 模型接口地址：只允许 `https`；`http` 只允许本机回环 `127.0.0.1`、`[::1]`、`localhost`；其他协议一律拒绝。控制台、Shell、Core（`models.set`）/ Guard（`reviewer.set`）各查一遍。
> 4. 这两项原来的 `not_available_yet` 全部去掉，熔断列表也不再按名字回退。
>
> 实现状态：**界面一侧**（本目录，分支 `agy/m4-finish-ui`）已按上面四条改完，见 `docs/handoff/M4-收尾-界面.md`；**Shell / Core 一侧**由 B 部分并行实现（分支 `agy/m4-finish-host`，见 `docs/handoff/M4-收尾-宿主.md`）。两边合并之前，旧 Shell 会对 `reviewer.get` / `reviewer.set` 回 `unknown_method`（设置页的审查模型一块会原样显示这个错误），熔断原因显示为「Guard 没有给出」。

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
3. **白名单**：`method` 必须在 `METHOD_NAMES` 里（84 个，其中 Guard 49 个）；`params` 按 `contract.ts` 严格校验类型、必填项、长度和取值范围，**不允许多余字段**。不认识的方法回 `unknown_method`，参数不对回 `invalid_params`。
   - `reviewer.set` 照 `docs/handoff/Guard-审查配置.md`「新接口契约」第 2 节校验（`mode: "off"` 不许带别的字段；`api_key` 只在 `key_action = set` 时出现、`key_env_var` 只在 `key_action = env` 时出现）。
   - **模型接口地址**（`models.set` 的 `config.base_url`、`reviewer.set` 的 `base_url`）：只允许 `https`；`http` 只允许 `127.0.0.1`、`[::1]`、`localhost`；其他协议一律拒绝。控制台表单已经先查过一遍（`ui/src/validation/baseUrl.ts`），Shell 不能因此省掉自己这一遍。
4. **原样转发**：标 `[Guard]` 的方法把 `params` 原样交给审批管道的同名方法，Guard 的结果原样放进 `result`；Guard 拒绝时把 Guard 的 `code` 放进 `error.code`。
5. **不外泄**：任何结果、事件里都不能出现令牌、管道名、Key（包括加密后的密文）。`reviewer.get` / `reviewer.set` 的结果本来就不带 Key，原样转发即可。
6. **不要在 Shell 里净化或改写卡片文字**：控制台自己会把双向控制符、零宽字符、控制字符显示成标记；Shell 改写反而会让你看到的和 Guard 记录的不一致。

## 3. 方法映射

### 3.1 直接转发给 Guard 审批管道（`ApprovalPipeClient.CallAsync`，49 个）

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
| `reviewer.get` | `reviewer.get` | M4 收尾新增。不带参数（Guard 对任何字段都回 `invalid_args`）。结果见下面 3.5，**没有 Key** |
| `reviewer.set` | `reviewer.set` | M4 收尾新增。`{mode:"off"}` 关闭（删除整套配置）；否则是一套完整的接口配置加 `key_action` 四选一。Shell 严格校验后原样转发，结果同 `reviewer.get`。失败时 Guard 原配置字节级不变，错误码 `invalid_args`、`key_protect_failed`、`reviewer_not_configurable`、`audit_unavailable`、`internal_error` 原样放进 `error.code` |
| `witness.get` | `witness.get` | M7-5 新增。不带参数；只返回主机名与状态，绝不回显完整推送 URL/密钥 |
| `witness.set` | `witness.set` | M7-5 新增。`{mode:"off"}` 关闭或 `{mode:"set", url, method?, body?, proxy_url?}`；严格校验 URL（`https` 或 `127.0.0.1`/`[::1]`/`localhost` 的 `http`，拒 userinfo/`#`）；可能触发提权确认 |
| `witness.test` | `witness.test` | M7-5 新增。不带参数；发送一次机外见证测试推送，错误码绝不回显 URL |
| `proxy.get` | `proxy.get` | M7-5 新增。不带参数；读取 Guard 服务账户显式出站代理 |
| `proxy.set` | `proxy.set` | M7-5 新增。`{mode:"off"}` 或 `{mode:"set", proxy_url}`；严格校验代理 URL；可能触发提权确认 |
| `net_proxy.status` | `net_proxy.status` | M6-4 新增。不带参数；查询 Guard 受控出站代理运行状态、端口与活跃会话数 |
| `net_proxy.rules.get` | `net_proxy.rules.get` | M6-4 新增。不带参数；读取平台浏览器域名白名单、自由区黑名单与允许端口 |
| `net_proxy.rules.set` | `net_proxy.rules.set` | M6-4 新增。更新出站代理域名白/黑名单与允许端口（1–65535）；触发提权确认 |
| `vd.status` | `vd.status` | VD-2 新增。不带参数；查询虚拟桌面运行/暂停状态、当前程序与最近 UIA 动作 |
| `vd.frame` | `vd.frame` | VD-2 新增。可选 `max_width?`（320–1920）；拉取最新隐藏桌面只读画面帧 |
| `vd.pause` | `vd.pause` | VD-2 新增。可选 `reason?`（≤ 200 字）；进入人工暂停态，Guard 强制拦截大脑写操作 |
| `vd.resume` | `vd.resume` | VD-2 新增。不带参数；恢复虚拟桌面运行 |
| `vd.stop` | `vd.stop` | VD-2 新增。可选 `reason?`（≤ 200 字）；立即强杀全部虚拟桌面进程树并销毁隐藏桌面 |
| `audit.list` | `audit.list` | M8-3 新增。分页与筛选浏览 MAC 审计链（`limit` 1–200、`offset` >= 0、`action`、`outcome`、`since`） |
| `rules.list` | `rules.list` | M8-3 新增。不带参数；列出全量自动放行规则与命中统计 |
| `rules.set_enabled` | `rules.set_enabled` | M8-3 新增。启用或停用指定自动放行规则；高敏配置触发提权确认 |
| `rules.delete` | `rules.delete` | M8-3 新增。删除指定自动放行规则；高敏配置触发提权确认 |
| `qq.channel.status` | `qq.channel.status` | M9-QQ 新增。无参；查询 QQ 连接状态、小号核验态、离线补读支持态、待处理好友申请与防失控熔断状态（不含 Token） |
| `qq.channel.config_get` | `qq.channel.config_get` | M9-QQ 新增。无参；读取 QQ 渠道配置快照（不含 Token 明文） |
| `qq.channel.config_set` | `qq.channel.config_set` | M9-QQ 新增。更新 `bot_qq`/`owner_qq`/`ws_url`（仅本机回环 `ws://127.0.0.1:<port>` 或 `ws://[::1]:<port>`）/`token`/`allowed_groups`/`friend_request_policy`（`card`\|`deny`），零多余字段 |
| `qq.channel.generate_token` | `qq.channel.generate_token` | M9-QQ 新增。无参；生成 32 字节强随机 Token，DPAPI 加密保存并仅在本次响应返回一次，前端不得持久保存或落日志 |
| `qq.channel.connect` | `qq.channel.connect` | M9-QQ 新增。无参；建立正向 OneBot WebSocket 连接、核验 `self_id` 并执行离线补读 |
| `qq.channel.disconnect` | `qq.channel.disconnect` | M9-QQ 新增。无参；主动断开 OneBot WebSocket 连接并停止自动重连 |
| `qq.channel.reset_circuit` | `qq.channel.reset_circuit` | M9-QQ 新增。可选 `action_id`；走 ADR-036 提权确认手动解除 QQ 防失控熔断，并推送 `overview.changed` |
| `qq.channel.friend_request_decide` | `qq.channel.friend_request_decide` | M9-QQ 新增。`request_id`、`approve`；主人审批 QQ 好友申请卡片，推送 `cards.changed` 与 `overview.changed` |

审批管道里另有 `rules.create/disable`、`maintenance.run`、`status`：Shell 的白名单**不要**放进这几个。

### 3.2 由 `ShellHost` 实现（4 个）

| 契约方法 | 实现 |
|---|---|
| `emergency.stop` | `ShellHost.EmergencyStopAsync()`，结果 `{guard_ok, core_notified}`（来自 `EmergencyResult`）。**不要**加确认框 |
| `emergency.resume` | `ShellHost.ResumeAsync()`，同上。Guard 仍停在沙箱 |
| `command.send` | `ShellHost.SendUserCommand(text)`；带 `ticket_id` 时要把票据号随 `user_command` 线路消息一起交给 Core（见 4.2）。结果 `{command_id, accepted}` |
| `overview.get` | Shell 汇总，见 3.4 |

### 3.3 经 Supervisor 转发给 Core（8 个；M4 桥接已补上 `core_request` / `core_response` 线路消息）

| 契约方法 | Core 一侧 |
|---|---|
| `activity.set` | 现有线路消息 `set_mode {mode}`（`Wire.SetMode`），把 `full_autonomous / steward_only / respond_only / paused` 换成 C# 枚举名 `FullAutonomous / StewardOnly / RespondOnly / Paused` |
| `journal.list` | 新增。从 `core.db` 的周期和步骤表读，`status`、`limit`、`before`（cycle_id）分页 |
| `spend.get` | 新增。`BudgetController.GetSnapshot()`，按 `contract.ts` 的 `SpendStatus` 换算：`breached_thresholds` 的 `daily_limit/monthly_limit/hourly_spike` → `daily/monthly/hourly` |
| `spend.set_limits` | 新增。`BudgetController.UpdateConfig()` 并写回 `llm.json` |
| `spend.grant_override` | 新增。`BudgetController.GrantTemporaryOverride(reason, hours → TimeSpan, extra_cny)` |
| `spend.revoke_override` | 新增。`BudgetController.RevokeTemporaryOverride()` |
| `models.get` | 新增。读 `LlmRouterConfig`，三档按 `TriageEndpointId / MainEndpointId / DeepEndpointId` 展开成 `tiers`；`key_status` 由 `EncryptedApiKey`（`stored`）/`ApiKeyEnvVar`（`env`）推出。**绝不返回 `EncryptedApiKey`** |
| `models.set` | 新增。`key.action = set` 时用 `DpapiSecretProtector` 加密后落盘，明文用完即丢、不写日志；`keep` 保留原值；`env` 只存变量名；`clear` 两者都清。`config: null` 清空这一档。**写入前按模型接口地址规则检查 `base_url`**（M4 收尾），不符合就拒绝，原有配置不变。支持可选 `thinking_effort` 与缓存命中输入/思考输出单价 |
| `models.fetch` | 新增。按 `{protocol, base_url, api_key?, tier?, use_system_proxy?}` 拉取远端模型列表，返回 `{ok, models, pricing?, error?}`（含网关单价或内置参考价）；校验 `base_url` 且永不回显 Key |
| `models.balance` | 新增。受控只读探测兼容网关账户余额（DeepSeek `/user/balance`、OpenRouter `/credits` 等），不支持的网关优雅返回 `supported: false`；严格校验 `base_url` 且永不回显 Key |
| `skills.list` | M6-4 新增。按 `status` / `name` / `limit` 列出技能轻量索引（不含正文） |
| `skills.get` | M6-4 新增。按 `skill_id` 或 `name` 按需读取技能完整正文与审计信息 |
| `skills.approve` | M6-4 新增。批准 `pending_approval` 受污染技能转正为 `active`（旧版自动归档） |
| `skills.reject` | M6-4 新增。拒绝 `pending_approval` 技能并归档记录原因 |
| `skills.archive` | M6-4 新增。归档已有技能（只追加账本，绝不物理删除） |
| `skills.ledger` | M6-4 新增。查询只追加技能审计账本 |
| `deliverables.list` | M6-4 新增。按 `status` / `limit` 列出成果交付卡片 |
| `deliverables.get` | M6-4 新增。按 `deliverable_id` 查询成果卡片详情 |
| `deliverables.approve` | M6-4 新增。复核源文件 SHA-256 并安全不覆盖复制到成果目录 |
| `deliverables.reject` | M6-4 新增。拒绝成果卡片并写入账本 |
| `memory.list` | M8-3 新增。按层（core/episodic/semantic）、污点与关键词浏览分层记忆 |
| `memory.history` | M8-3 新增。查询 CoreMemoryGitStore 提交历史（`limit` 1–50） |
| `memory.rollback` | M8-3 新增。将核心记忆回滚到指定 7–40 位十六进制提交 |
| `memory.staged.list` | M9 Phase 1 新增。列出待审核外部受污染记忆升格队列 |
| `memory.staged.approve` | M9 Phase 1 新增。反社工单条人工审核批准升格（禁止批量批准） |
| `memory.staged.reject` | M9 Phase 1 新增。丢弃待审核外部受污染记忆条目 |
| `persona.public.get` | M9 Phase 1 新增。读取公开人设文件 `PUBLIC_PERSONA.md` |
| `persona.public.set` | M9 Phase 1 新增。保存公开人设文件 `PUBLIC_PERSONA.md` |
| `translate.text` | 只读按需翻译接口（Core）：先脱敏再调用 Google 翻译将非中文思考过程译为中文（`target_lang?: "zh-CN"`），失败优雅降级 |
| `games.list` | M8-3 新增。不带参数；查询内置游戏数量、自定义让路进程清单与当前活跃游戏 |
| `games.set` | M8-3 新增。保存自定义 `.exe` 游戏进程清单（拒绝系统进程、路径与通配符） |
| `bili.status` | M9 Phase 1 新增（Guard）。查询 B 站小号登录状态、风控冷却状态与今日互动计数 |
| `bili.login.start` | M9 Phase 1 新增（Guard）。启动隔离平台浏览器供主人亲手扫码登录 B 站小号 |
| `bili.video.publish` | M9 Phase 1 新增（Guard）。主人对 B 站视频投稿审批卡片执行批准发布或拒绝 |

`models.set_reviewer`（「审查模型用大脑的哪一档」）在 M4 收尾**作废**：审查模型改成 Guard 自己的一套独立配置，见 3.1 的 `reviewer.get` / `reviewer.set`。

这些消息要有请求 id 和响应，建议在 `Wire` 里加一对 `core_request {id, method, params}` / `core_response {id, ok, result|error}`，由 Supervisor 透传，Shell 负责超时。

### 3.4 `overview.get` 的来源

| 字段 | 来源 |
|---|---|
| `life.state`、`life.game_process` | `ShellView.Tray`、`ShellView.GameProcess`（来自 Core 的 `core_status`） |
| `life.safe_mode_reason` | Supervisor 的 `status {safe_mode}` 目前没有原因字段，需要补 |
| `activity_mode` | `core_status` 的 `mode` |
| `next_alarm` | `core_status` 的 `next_wake`；**理由**目前没有，需要 Core 在 `core_status` 里加 `next_wake_reason` |
| `permission` | Guard `mode.get` |
| `breakers` | Guard `status.breakers` **原样**放进来，不改名：`[{name, tripped_at, reason}]`，按 `name` 升序，没有熔断时是 `[]`。`reason` 已经过 Guard `DisplaySanitizer.SanitizeReason`（双向控制符、零宽字符、控制字符转义成 `⟦U+XXXX⟧`，换行压成空格），里面可能有大脑给出的工具名；控制台按不可信文字显示（`UntrustedText`）。原来的 `detail` 字段和「按名字回退」都去掉 |
| `spend` | 同 `spend.get` |
| `pending.delete`、`pending.escalation` | Guard `status.pending_cards` 只有总数；Shell 用 `cards.list` 按 `kind` 分别数 |
| `alerts` | Guard `alerts.list` |
| `connections.guard`、`connections.security_alert` | `ShellView.GuardConnected`、`ShellView.SecurityAlert` |
| `connections.core` | 安全模式或 Core 不在时为 false |
| `reviewer_configured`、`pre_quarantine` | Guard `status` |

### 3.5 审查模型（`reviewer.get` / `reviewer.set`）

格式以 `docs/handoff/Guard-审查配置.md`「新接口契约」为准，`contract.ts` 的 `ReviewerConfig`、`ReviewerSetParams` 照抄。

- 结果：`{ok, configured, protocol, base_url, model, input_price_per_million_cny, output_price_per_million_cny, timeout_seconds, use_system_proxy, key_status: "none"|"stored"|"env", key_env_var}`。**永远没有 Key**（明文、密文都没有）。`configured = false` 时仍可能带着已保存的非敏感字段（例如 `key_status = env` 但环境变量没设置）。
- 参数：`{mode:"off"}`，或者 `{mode:"set", protocol, base_url, model, key_action, api_key?, key_env_var?, input_price_per_million_cny, output_price_per_million_cny, timeout_seconds, use_system_proxy}`。控制台总是写明 `mode: "set"` 并带上全部可选字段。
- 控制台的做法（`ui/src/pages/ReviewerSettings.tsx`）：
  - 和大脑的三档模型分开成单独一块，写明「审查模型独立于大脑的模型，要单独填 Key，这样大脑左右不了审查它的那个模型」；
  - Key 四选一：设置新 Key、只写环境变量名、保留已存的 Key、清除。Key 是密码框，**永不回显**；点保存的那一刻就从表单里清掉，保存失败也一样；换成别的选项时已经敲进去的 Key 也立即丢掉；
  - 「关闭审查模型」要再确认一次，然后只发 `{mode:"off"}`；
  - Base URL 在表单里先按模型接口地址规则查；后端拒绝时，把错误代码和说明原样显示（说明按不可信文字显示）。
- 它走 Guard，不经过 Core：安全模式（大脑不在）时照样能配置。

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
