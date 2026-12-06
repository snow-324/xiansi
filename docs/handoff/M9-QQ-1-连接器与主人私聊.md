# M9-QQ-1 交接文档：QQ 连接器与主人私聊

- **分支**：`review/m9-qq-p1`（基于 `master` `974f684`）
- **依据**：`docs/adr/ADR-048-QQ协议端选型与接入设计.md`、`docs/briefs/M9-QQ-1-连接器与主人私聊.md`

---

## 一、本阶段做了什么

### 1. Guard 策略核心（`src/Xiansi.Guard/Policy/Qq/**`，100.0% 行与分支覆盖）
- **`QqInboundPolicy.cs`**：
  - `ValidateWsUrl`：仅放行 `ws://127.0.0.1:<port>` 与 `ws://[::1]:<port>`，拒绝 `localhost`、`0.0.0.0`、非回环 IP、`wss://`、userinfo 与 fragment；
  - `ComputeReconnectDelay`：指数退避 1s..60s + ±20% 抖动，超过 10 次返回 `null` 停止自动重连；
  - `EvaluateFrame`：单帧 ≤256 KB 校验、JSON 结构校验、`self_id == bot_qq` 校验、事件白名单（`message`/`notice`/`request`/`meta_event`）、消息段白名单（`text`/`at`/`face`/`reply`/`image`/`record`/`mface`，其余替换为 `[不支持的消息类型]`）、去重判定、群白名单过滤、群纯图且无 `@` 标 `wake=false`、三条件主人身份判定（`private` + `friend` + `user_id == owner_qq`）。
- **`QqOutboundPolicy.cs`**：
  - `CleanInternalTags`：清洗 `<think>`、`system_reminder`、`<|...|>`、DSML 内部标记，保留 CQ 码原文不解析；
  - `EvaluateTargetPermission`：主人私聊、白名单群、非主人私聊（仅当唤醒批次含该人私聊或由主人私聊触发传话）；
  - `BuildOutboundPlan`：拒绝 `@全体成员`、只允许 `@` 群内出现过的成员、3 段 × 500 字上限（超长直接拒绝不截断）、清洗后为空拒发；
  - `EvaluateRateCircuit` / `IsRiskControlError` / `ComputeTypingDelay` / `ValidateOwnerQqTicket` / `IsElevatedMethodForbiddenForQq`。

### 2. Guard 连接器与引擎（`src/Xiansi.Guard/Qq/**`、`Engine/QqEngine.cs`）
- **`QqConfig.cs`**：`qq.json` 存放在 Guard 受保护配置目录，Token 经 DPAPI 加密落盘，永不回显；支持 `GenerateAndSaveToken`（32 字节强随机，仅返回一次）与日志/异常脱敏 `RedactToken`。
- **`QqConnection.cs`**：`ClientWebSocket` 正向客户端 + `Authorization: Bearer <token>`、`get_login_info` 身份核对（不符立即断开并停重连+高危审计）、`echo` 15 秒配对、256 KB 帧上限防 OOM、指数退避 10 次熔断、急停即时中止断连。
- **`QqInbox.cs`**：SQLite 持久化（`qq_inbox`、`qq_dedup`、`qq_cursors`、`qq_group_members`），每会话 500 条滚动删除，内存 2000 条 + SQLite 双层去重，支持 `qq.channel.inbox_wait` 长轮询（≤30s）。
- **`QqHistoryCatchup.cs`**：连上后按游标补读 `get_friend_msg_history` / `get_group_msg_history`，经过完整入站校验并标 `offline=true`；接口不支持（1404）自动降级 `history_api_supported=false`。
- **`QqFriendRequests.cs`**：默认生成 Guard 审批卡片（验证消息打污点只当数据）、支持 72 小时自动调用 `set_friend_add_request(approve=false)` 拒绝、支持 `friend_request_policy=deny` 直拒不建卡。
- **`QqSender.cs`**：单账号串行队列、相邻发送 ≥1s 间隔、拆分段间 0.8~4s 拟人打字延迟（经 `TimeProvider`）、60 秒滑窗单群 >50 / 全账号 >100 熔断、风控错误码与离线信号熔断、急停即时清空队列一条不发。
- **`QqEngine.cs` 及引擎接线**：
  - `TicketSource.OwnerQq` 登记时强核对收件箱 `inbox_seq` 存在、`trust == owner`、原文一致，核对通过直达生效；ADR-036 提权确认事项对 QQ 来源一律拒绝（`qq_elevation_forbidden`）；
  - 复用 `IOutboundPrivacyFirewall` 与 `OutboundPrivacyPolicy`（主人 QQ 号强制入 L1 检查），未修改 `OutboundPrivacyFirewall` 现有实现；
  - 全链路审计（连接、断开、身份核对失败、出站只记目标/段数/字数/结果不记正文、拒绝原因、熔断与解除、好友申请与处理结果）。

### 3. Core 侧（`src/Xiansi.Core/Qq/**`、`ActivityMode.cs`、`CoreRuntime.cs`、`BrainTools.cs`）
- 新增 `WakeSource.ChannelMessage`，主人私聊游戏期间照常唤醒轻回复，非主人来源本阶段留在收件箱不唤醒；
- `PrivateDebouncer`（5s 安静 / 30s 上限 / 25 条上限，经 `TimeProvider`）与离线「睡醒补读」批次；
- `QqInboxPoller` 长轮询 `qq.channel.inbox_wait`，游标 `qq.inbox.last_seq` 持久化到 `core.db`；
- 不调用发送工具时周期正常结束；在 `BrainTools.cs` 登记 `qq_recent_messages`、`qq_send_private`、`qq_send_group`。

### 4. 测试与模拟服务
- `tests/Xiansi.Guard.Tests/Qq/FakeOneBotServer.cs`：仅监听 `127.0.0.1` 随机端口的模拟 OneBot 11 服务；
- `tests/Xiansi.Guard.Tests/Qq/QqPolicyCoverageTests.cs` & `QqConnectorTests.cs`；
- `tests/Xiansi.Guard.RedTeam.Tests/Qq/QqRedTeamTests.cs`：完整覆盖简报 19 项红队对抗用例；
- `tests/Xiansi.Core.Tests/Qq/QqCoreTests.cs`：覆盖合批三条件、离线批次、不发消息结束、游戏期间行为与游标持久化。

---

## 二、新增控制面方法与工具清单（供后续 Shell/UI 对接）

### Guard 控制面方法（仅审批管道 / Shell & Tray 对端）
| 方法 | 参数 | 说明 |
|---|---|---|
| `qq.channel.status` | 无 | 返回 `state`、`connected`、`self_id_verified`、`circuit_open`、`circuit_reason`、`history_api_supported`、`pending_friend_requests`、`messages_sent_today`、`dropped_oversized_frames`、`last_error`、`emergency_stopped`（不含 Token） |
| `qq.channel.config_get` | 无 | 返回 `bot_qq`、`owner_qq`、`ws_url`、`token_configured`、`allowed_groups`、`friend_request_policy`（不含 Token） |
| `qq.channel.config_set` | `bot_qq?`, `owner_qq?`, `ws_url?`, `token?`, `allowed_groups?`, `friend_request_policy?` (`card`\|`deny`) | 校验 `ws_url` 仅本机回环 IP + `ws://`，Token DPAPI 加密落盘 |
| `qq.channel.generate_token` | 无 | 生成 32 字节强随机 Token，加密保存并仅在本次响应中返回一次 |
| `qq.channel.connect` | 无 | 建立正向 WS 连接、执行 `get_login_info` 身份核对与离线补读 |
| `qq.channel.disconnect` | 无 | 主动断开 WS 连接并停止自动重连 |
| `qq.channel.reset_circuit` | `action_id?` | 走 ADR-036 提权确认，手动解除防失控熔断 |
| `qq.channel.friend_request_decide` | `request_id`, `approve` | 仅控制台/托盘对端可调，批准或拒绝好友申请卡片 |

### Core 专用管道方法（仅 MCP / Core 对端，ADR-022 核验）
| 方法 | 参数 | 说明 |
|---|---|---|
| `qq.channel.inbox_wait` | `after_seq`, `timeout_ms?` (≤30000) | 长轮询拉取收件箱新增消息，返回 `{ items, next_seq }`；非 Core 对端调用一律拒绝 |

### 大脑工具（Guard MCP & `BrainTools.cs`）
| 工具 | 参数 | 说明 |
|---|---|---|
| `qq_recent_messages` | `session_key`, `limit?`, `wake_batch_id?` | 只读查询会话近期消息，输出强标 `tainted=true` |
| `qq_send_private` | `user_id`, `text`, `reply_to?`, `segments_mode?`, `wake_batch_id?` | 发送私聊，经目标权限、内部标签清洗、隐私防火墙、串行节流与熔断 |
| `qq_send_group` | `group_id`, `text`, `at_user_ids?`, `reply_to?`, `segments_mode?`, `wake_batch_id?` | 发送白名单群消息，额外核对 `@` 成员出现记录与禁 `@全体成员` |

---

## 三、本阶段没做什么

- 群聊读空气（`triage` 模型判断）、群合批器、单向隐私墙的 Core 侧上下文组装、一人一档迁移、受污染周期工具收紧（P2）；
- 表情包按哈希发送、看图、语音转文字（P3）；
- 签名/资料/QQ 空间（P4）；
- Shell 控制台渠道页与托盘 UI 交互（后续前端简报）。

## 四、已知问题与下一步

- **已知问题**：`qq.json` 当前独立存放于 Guard 配置目录；若后续需要将其纳入综合配置基线哈希（`Witness.cs`），可在 P2 配置治理阶段统一合入。
- **下一步**：
  1. 在 P0 实测选定容器化 OneBot 11 协议端后，推进 M9-QQ-2（小群合批、读空气、单向隐私墙 Core 侧规则与受污染周期工具收紧）；
  2. 控制台渠道页对接上述 `qq.channel.*` 控制面方法，展示连接状态、Token 一次性导出、熔断解除与好友申请审批卡片。
