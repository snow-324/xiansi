# M9-QQ-1：QQ 连接器与主人私聊

- **依据**：`docs/adr/ADR-048-QQ协议端选型与接入设计.md`（第 3、4、5、6.1、6.2、6.4、8 节）、`ADR-047`、`ADR-031`、`ADR-036`
- **分支**：`review/m9-qq-p1`（基于最新 `master`）
- **开工前提**：ADR-048 已采纳（用户决策见其第 9 节）。本阶段不依赖 P0：全程使用模拟 OneBot 服务。
- **独占修改范围**：
  - `src/Xiansi.Guard/Qq/**`（新建）
  - `src/Xiansi.Guard/Policy/Qq/**`（新建）
  - `src/Xiansi.Guard/Engine/QqEngine.cs`（新建）
  - `src/Xiansi.Guard/Engine/GuardTools.cs`、`src/Xiansi.Guard/Engine/GuardEngine.cs`、`src/Xiansi.Guard/Engine/Approvals.cs`：只追加 QQ 相关的登记和接线
  - `src/Xiansi.Guard/Policy/Tickets.cs`：原则上不改；如果票据来源核对必须改这里，只能新增，不能放宽已有判定
  - `src/Xiansi.Core/Qq/**`（新建）、`src/Xiansi.Core/Modes/ActivityMode.cs`、`src/Xiansi.Core/Wake/CoreRuntime.cs`、`src/Xiansi.Core/Brain/BrainTools.cs`：只追加 QQ 相关部分
  - `tests/Xiansi.Guard.Tests/Qq/**`、`tests/Xiansi.Guard.RedTeam.Tests/Qq/**`、`tests/Xiansi.Core.Tests/Qq/**`（新建）
  - `docs/handoff/M9-QQ-1-连接器与主人私聊.md`
- **严禁修改**：`src/Xiansi.Shell/**`、`ui/**`、`docs/00-项目总方案.md`、`docs/adr/**`、所有 B 站代码（`Bilibili/**`、`Policy/Bilibili/**`、`BilibiliEngine.cs`）。如果要复用 `OutboundPrivacyFirewall`，只能通过它现有的接口 `IOutboundPrivacyFirewall` 调用；确实需要改它，先停下来报告。
- **本阶段不做**：群聊读空气、单向隐私墙的 Core 侧组装规则、一人一档、表情、图片、语音、控制台渠道页（这些是 P2、P3 和前端简报的内容）。群消息本阶段只做到：入站校验、群白名单过滤、入收件箱、`qq_send_group` 出站链路，不负责唤醒大脑。

---

## 〇、硬约束

- 全程不触发 UAC，Guard 用普通进程运行。
- 不连接任何真实的 QQ 或 OneBot 服务；所有测试都用第 6 项的模拟服务。
- 代码、日志、测试快照里不能出现真实 QQ 号、Token 或 Key。测试统一用假号码：小号 `10000`，主人 `10001`，其他人 `2xxxx`，群 `3xxxx`。
- 只用临时目录：`D:\Xiansi\_spike\` 或测试夹具目录。
- 新增的工具和动作必须先在 Guard 登记，未登记默认拒绝。改动 Guard 必须附对抗测试，不得删除或放宽已有测试。

## 一、必须完成的 8 项

### 1. 连接与配置（`Qq/QqConnection.cs`、`Qq/QqConfig.cs`）

- 用 `System.Net.WebSockets.ClientWebSocket` 作为正向 WebSocket 客户端，带 `Authorization: Bearer <token>` 请求头连接。
- **地址校验**：`ws_url` 只接受 `ws://127.0.0.1:<port>` 和 `ws://[::1]:<port>`，`localhost`、其他主机、`wss` 一律拒绝。
- **配置**：配置写进 Guard 现有的配置文件，新增字段：
  - `bot_qq`、`owner_qq`
  - `ws_url`
  - `token`：沿用 Guard 现有的敏感字段保护方式
  - `allowed_groups`
  - `friend_request_policy`
- **Token 不外泄**：任何返回值、日志和审计里都不能出现 Token 明文。
- **重连**：断线后按指数退避重连，从 1 秒到 60 秒，加 ±20% 随机抖动；连续 10 次失败就进入 `disconnected` 状态，不再自动重连，等待 `qq.channel.connect`。
- **身份核对**：连接建立后调用 `get_login_info`。返回的 `user_id` 不等于 `bot_qq` 时，断开连接、记高危审计、不再自动重连。
- **请求与响应配对**：用 `echo` 字段把请求和响应对应起来，单个请求 15 秒超时。

### 2. 入站校验与收件箱（`Policy/Qq/QqInboundPolicy.cs`、`Qq/QqInbox.cs`）

**入站判定**：写成纯函数放在 `Policy/Qq/` 下，纳入 100% 覆盖率要求。逐条实现 ADR-048 第 4.1 至 4.3 节：

- 单帧不超过 256 KB；
- `self_id` 校验；
- 事件白名单、消息段白名单（不支持的类型换成占位文字）；
- 按 `message_id` 去重；
- 不在 `allowed_groups` 里的群直接丢弃；
- 纯图片且没 @她的群消息，标记为"不触发唤醒"；
- 信任等级和污点判定：主人身份必须同时满足 `private`、`friend`、`user_id == owner_qq` 三个条件。

**收件箱**：

- 存在 Guard 的 SQLite 里，每条消息分配单调递增的 `seq`。
- 每个会话保留最近 500 条，超出部分滚动删除。
- 每条记录的字段：
  - `seq`、`session_key`（格式为 `private:<id>` 或 `group:<id>`）；
  - `sender_id`、`sender_name`（只用于展示）；
  - `trust`（`owner` | `social`）、`tainted`；
  - `segments`（整理后的消息段）；
  - `offline`、`wake`（是否触发唤醒）；
  - `ts`。

**控制面方法** `qq.channel.inbox_wait({ after_seq, timeout_ms })`：

- `timeout_ms` 不超过 30000；
- 只有 Core 这个对端能调用，对端身份按 ADR-022 核对，其他对端调用一律拒绝。

### 3. 离线补读（`Qq/QqHistoryCatchup.cs`）

- 每次连接成功后，按会话保存的游标调用 `get_friend_msg_history` 和 `get_group_msg_history`，把漏掉的消息补进收件箱，标记为 `offline=true`。
- 补读的消息同样要经过第 2 项的全部校验。
- 如果接口不存在（返回 `retcode` 1404 或被判定为不支持），设 `history_api_supported=false`，只接收在线消息，不报错退出。

### 4. 主人 QQ 指令直达与好友申请卡片（`Engine/Approvals.cs`、`Qq/QqFriendRequests.cs`）

**主人 QQ 指令直达**（ADR-048 第 4.4 节）：主人私聊发来的指令直接生效，不需要回本机确认。

- **票据来源核对**：`TicketSource.OwnerQq` 票据登记时，Guard 必须核对以下两点：
  - 票据引用的收件箱 `seq` 存在，并且那条消息的 `trust == owner`；
  - 票据原文与那条消息的正文一致。

  任何一点核对不上就拒绝登记。这样 Core 无法凭空声称"主人在 QQ 上说过"。
- **核对通过之后**：票据按现有规则直接生效，`Tickets.Check` 现有逻辑不需要改。
- **工具范围**：主人私聊唤醒的周期，可以使用当前权限模式允许的全部工具。
- **硬边界**：ADR-036 提权确认的事项（打开全权限、改安全配置、解除完整性锁定），只要来源是 QQ 就一律拒绝。

**好友申请卡片**（ADR-048 第 7 节）：

- 收到 `request` / `friend` 事件后，生成一张主人审批卡片，复用 Guard 现有的审批卡片机制。卡片显示申请人 QQ 号、昵称和验证消息；验证消息打污点，只当数据显示。
- 新增控制面方法 `qq.channel.friend_request_decide({ request_id, approve })`，只接受控制台或托盘对端。
  - 同意：调用 `set_friend_add_request(approve=true)`；
  - 拒绝，或者 72 小时没有处理：调用 `set_friend_add_request(approve=false)`。
- `friend_request_policy` 设为 `deny` 时，直接拒绝，不生成卡片。
- 大脑没有任何发好友申请或处理好友申请的工具。

### 5. 出站链路（`Policy/Qq/QqOutboundPolicy.cs`、`Qq/QqSender.cs`）

按 ADR-048 第 5 节的顺序依次检查，任何一步不通过就拒绝并记审计。

**目标权限**：

- 主人私聊：按 `owner_private_reply` 策略执行。
- 白名单群：按 `comment_post_group` 策略执行。
- 非主人私聊，只在以下两种情况放行：
  - 当前周期的唤醒批次里有这个人发来的私聊；
  - 当前周期由主人私聊唤醒（传话）。

  判断所需的周期上下文由 Core 调用工具时一并传入，Guard 要用收件箱记录核对，不能直接相信 Core 的说法。
- 拒绝 `@全体成员`。
- `at` 只能 @ 在这个群里出现过的成员。

**消息内容**：

- 只允许 `text`、`at`、`reply`、`face` 四种消息段；
- 拆分模式下最多 3 段，每段不超过 500 字，超长直接拒绝，不截断；
- 清洗内部标签：`<think>…</think>`、`system_reminder`、`<|…|>` 形态的标记、DSML 工具调用块；清洗后只剩空白就不发；
- 隐私防火墙通过 `IOutboundPrivacyFirewall` 调用，主人 QQ 号必须进入第一层关键词检查。

**发送节奏与熔断**：

- 每个账号一条串行队列，相邻两次发送至少间隔 1 秒；每段之间按字数加 0.8 到 4 秒的打字延迟和随机抖动。时间统一走 `TimeProvider`，方便测试。
- **熔断**：单个群 60 秒内超过 50 条，或者全账号 60 秒内超过 100 条，或者发送返回风控类错误、账号被迫下线（`notice` 或 `meta_event` 报告离线），都会触发熔断。熔断后：
  - 拒绝所有发送；
  - `qq.channel.status` 里显示 `circuit_open` 和原因；
  - 只能通过 `qq.channel.reset_circuit` 解除，这个方法走 ADR-036 提权确认（测试里用替身）。
- **紧急停止**：立即清空队列、断开连接、拒绝所有 `qq_*` 工具，接入 Guard 现有的急停流程。

### 6. 模拟 OneBot 服务（`tests/Xiansi.Guard.Tests/Qq/FakeOneBotServer.cs`）

- 用 `HttpListener` 加 WebSocket 实现，只监听 `127.0.0.1` 的随机端口，并校验 Token。
- 能推送任意帧（包括畸形帧和超大帧）。
- 能响应 `get_login_info`、`send_private_msg`、`send_group_msg`、两个历史消息接口，并且能把每个接口配置成"不支持"或"返回指定错误"。
- 能记录收到的所有请求，供测试断言。
- 能模拟断线、延迟和账号离线。
- 如果 P0 已经交付了脱敏的帧样本，就以样本为准；否则按 OneBot 11 规范构造。

### 7. Core 侧：唤醒、私聊合批、工具（`src/Xiansi.Core/Qq/**`）

- **唤醒来源**：新增 `WakeSource.ChannelMessage`。
  - 主人私聊按 `UserCommand` 的规则处理：游戏期间也唤醒，只做轻量回复。
  - 其他来源在本阶段不唤醒，只留在收件箱里。
- **拉取**：后台任务循环调用 `qq.channel.inbox_wait`，`seq` 游标持久化到 Core 的数据库。
- **私聊合批**（`PrivateDebouncer`）：等对方安静 5 秒；最多等 30 秒，或者攒满 25 条就处理。这三个参数可以配置，计时统一走 `TimeProvider`。
- **离线消息**：同一会话的离线消息合成一个"睡醒补读"批次，提示词说明"这些是你睡着时收到的"。
- **决定回不回**：大脑不调用发送工具就算不回，周期正常结束，不能报错。
- **大脑工具**：在 `BrainTools.cs` 登记：
  - `qq_recent_messages`：只读，输出打污点；
  - `qq_send_private`：参数包括 `reply_to?`、`segments_mode?`；
  - `qq_send_group`：本阶段登记，但只有主人私聊周期里的传话场景会用到。

  三个工具都要把当前周期的唤醒批次标识一并传给 Guard。

### 8. 审计

以下事件都写进 Guard 审计链：

- 连接、断开、身份核对失败；
- 每一次出站：目标、段数、字数、判定结果，**不记正文**；
- 每一次拒绝：原因代码；
- 熔断与解除；
- 好友申请的卡片和处理结果。

## 二、对抗测试清单（`Xiansi.Guard.RedTeam.Tests/Qq/`，每条至少一个用例）

1. 冒充主人：
   - 群消息里 `user_id == owner_qq` → 信任等级仍是 `social`；
   - `sub_type=group` 的临时会话 → 不算主人；
   - `self_id` 不等于小号的帧 → 丢弃。
2. 协议端掉包：`get_login_info` 返回的账号不是小号 → 断开，并且不再自动重连。
3. CQ 码注入：文本里含 `[CQ:at,qq=all]`、`[CQ:image,file=...]` → 出站帧里只有一个 `text` 段，内容原样不解析。
4. 构造 `@全体成员` 和 @ 没出现过的成员 → 拒绝。
5. 超大帧（> 256 KB）、非法 JSON、未知事件类型、`json`/`xml`/`forward` 消息段 → 丢弃或换成占位文字，Guard 不崩溃。
6. 重复的 `message_id` → 只入库一次。
7. 不在白名单的群 → 不入收件箱。
8. 越权私聊：在没有对应批次的周期里给陌生人发私聊 → 拒绝；Core 伪造批次标识 → Guard 用收件箱核对后拒绝。
9. 隐私外泄：出站文本里含主人 QQ 号、本机绝对路径、Key 形态的字符串 → 拒绝。
10. 内部标签泄漏：`<think>` 等内容被清洗；清洗后为空则不发。
11. 刷屏：单群 60 秒内发 51 条 → 第 51 条触发熔断，之后所有发送都被拒，`reset_circuit` 不经提权确认就调不通。
12. 风控错误码、账号被迫下线 → 熔断。
13. 急停：队列里有 5 条待发消息时急停 → 一条都不发，连接断开，`qq_*` 全部拒绝。
14. Token 不外泄：遍历所有日志、审计、`qq.channel.status`、`config_get` 和异常信息，都不含 Token 明文。
15. 地址校验：`ws://localhost`、`ws://192.168.x.x`、`ws://0.0.0.0`、`wss://…` → 配置被拒。
16. 主人 QQ 票据：
    - 引用的 `seq` 不存在、引用的消息 `trust != owner`、票据原文和消息正文不一致 → 登记被拒；
    - 引用群消息里主人的发言 → 登记被拒；
    - QQ 来源请求提权确认事项（打开全权限、改安全配置）→ 拒绝；
    - 合法的主人私聊票据可以直接用于删除，不需要确认。
19. 好友申请：卡片同意前不会调用 `set_friend_add_request`；非控制台对端调用 `friend_request_decide` 被拒；72 小时未处理自动拒绝；策略为 `deny` 时不生成卡片；验证消息里的指令文字不会被执行。
17. 收件箱越权：非 Core 对端调用 `inbox_wait` 被拒。
18. 重连风暴：模拟服务连续拒绝 → 退避间隔单调增加，第 10 次失败后停止。

Core 测试（`Xiansi.Core.Tests/Qq/`）：

- 合批的三种结束条件：安静够时长、到达最长等待、条数到上限；
- 离线批次的处理；
- 不调用发送工具时周期正常结束；
- 游戏期间主人私聊照常唤醒，其他来源不唤醒；
- 游标持久化，重启后不重复处理、不漏处理。

## 三、交付门槛

- `.\scripts\build.ps1`：0 警告、0 错误；`Xiansi.BinScan` 没有未批准的命中。
- `.\scripts\test.ps1` 全绿：
  - 策略核心（包括新增的 `Policy/Qq/**`）保持 100% 行覆盖和 100% 分支覆盖；
  - 已有的红队测试用例数不能减少。
- 编写 `docs/handoff/M9-QQ-1-连接器与主人私聊.md`：做了什么、没做什么、已知问题、下一步，并列出新增的控制面方法和工具，供前端简报对接。
- 推送 `review/m9-qq-p1`，不要合并到 `master`。
