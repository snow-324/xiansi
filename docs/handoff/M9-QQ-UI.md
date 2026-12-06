# M9-QQ-UI 交接文档：QQ 渠道桥接、控制台渠道面板与好友申请审批卡片

- **分支**：`review/m9-qq-ui`（基于 `master` `949edb4`，独立工作树 `D:\Xiansi\_spike\wt-m9-qq-ui`）
- **依据**：`docs/adr/ADR-048-QQ协议端选型与接入设计.md`、`docs/handoff/M9-QQ-1-连接器与主人私聊.md`（第二节控制面方法清单）

---

## 一、本阶段做了什么

### 1. Shell 桥接白名单、严格校验与转发（零多余字段）
- **`src/Xiansi.Shell/Bridge/BridgeValidator.cs`**：
  - 白名单方法总数 `76 → 84`，Guard 转发方法 `41 → 49`，新增 8 个 QQ 控制面方法：`qq.channel.status`、`qq.channel.config_get`、`qq.channel.config_set`、`qq.channel.generate_token`、`qq.channel.connect`、`qq.channel.disconnect`、`qq.channel.reset_circuit`、`qq.channel.friend_request_decide`；
  - 明确**不纳入** Core 专用的 `qq.channel.inbox_wait`（前端调用一律回 `unknown_method`）；
  - 无参方法严格要求空对象 `{}`；`qq.channel.config_set` 零多余字段校验，新增 `IsAllowedQqLoopbackWsUrl` 仅放行 `ws://127.0.0.1:<port>` 与 `ws://[::1]:<port>`（拒绝 `localhost`、非回环 IP、`0.0.0.0`、`wss://`、缺省端口、userinfo、`#` 片段与控制字符），`friend_request_policy` 仅允许 `"card" | "deny"`；
  - `qq.channel.reset_circuit` 仅允许可选 `action_id`；`qq.channel.friend_request_decide` 仅允许必填 `request_id` 与布尔 `approve`。
- **`src/Xiansi.Shell/Bridge/ConsoleBridge.cs`**：
  - 将 `qq.channel.reset_circuit` 加入 `ElevatedConfirmationMethods`（走 ADR-036 提权确认）与 `OverviewMutationMethods`；
  - 将 `qq.channel.friend_request_decide` 加入 `CardMutationMethods` 与 `OverviewMutationMethods`（审批后自动推送 `cards.changed` 与 `overview.changed`）。
- **`ui/src/bridge/contract.ts`、`mock.ts`、`scenarios.ts`、`README.md`、`ui/src/validation/qqWsUrl.ts`**：
  - 同步补充 8 个控制面方法契约、`METHOD_COUNT = 84`、模拟桥接与场景（`m9_qq_circuit_open`、`m9_qq_friend_request`）、前端回环地址校验与 README 映射表。

### 2. 控制台左侧「渠道」升级为 B 站 + QQ 并列直达 & 新增 `QqChannelPanel.tsx`
- **`ui/src/App.tsx` & `ui/src/components/CommandPalette.tsx`**：
  - 左侧主导航导轨 `channels` 域升级为「渠道」（`pages: ['bilibili', 'qq']`），点击导轨直达渠道域并一眼可见「B 站渠道」与「QQ 渠道」两个清晰页内切换标签；同步加入 Ctrl+K 快捷直达项。
- **`ui/src/pages/QqChannelPanel.tsx`**：
  - **状态区**：展示连接状态、小号 `self_id` 核验态、历史消息补读支持态（不支持时展示醒目降级横幅提示仅接收在线消息）、待处理好友申请数、防失控熔断状态与「解除熔断（需提权）」按钮、一键「连接 / 断开」与全局急停开关；
  - **配置表单**：支持配置小号 `bot_qq`、主人 `owner_qq`、本机 `ws_url`（前端先拦 `localhost`/非回环/`wss`）、白名单小群 `allowed_groups` 与好友申请策略（`卡片审批` / `全部拒绝`）；
  - **一次性 Token 面板**：不回显已有 Token，点击「生成新 Token」调用 `qq.channel.generate_token` 仅在组件内存态展示一次，提供「一键复制」与「我已复制并隐藏」，卸载即清除、绝不持久化或落日志。

### 3. 审批卡片页支持 QQ 好友申请专属卡片
- **`ui/src/components/CardViews.tsx` & `ui/src/pages/CardsPage.tsx`**：
  - 新增 `isQqFriendRequestCard` 识别 `origin === 'qq:friend_request'` / `action.tool === 'qq_friend_request'` 卡片，并修复无 `consequences` 字段时的空安全；
  - 清晰展示申请人 QQ 号、昵称（`UntrustedText` 隔离）与**强制 `UntrustedText` 纯文本隔离的验证消息**（显式标注「受污染外部数据 · 非指令」，防 XSS 与提示词注入）；
  - 点击「同意 / 拒绝」解析 `request_id`（优先取 `card.action.request_id`，缺失时按 `card_id` / `user_id` 匹配 `qq.channel.status.pending_friend_requests`）并调用 `qq.channel.friend_request_decide`。

### 4. 测试覆盖
- 新增 `tests/Xiansi.Shell.Tests/M9QqConsoleBridgeTests.cs` 并同步更新既有 5 个桥接测试的方法计数断言（`76 → 84`、`41 → 49`）；
- 新增 `ui/src/m9-qq.test.tsx` 并同步更新既有前端契约与导轨测试（零删减已有测试）。

---

## 二、本阶段没做什么

- 未触碰 `src/Xiansi.Guard/**`、`src/Xiansi.Core/**`、`scripts/**`、`docs/00-项目总方案.md`、`docs/adr/**`；
- 未接入真实 QQ 协议端容器、真实 QQ 号或真实 Token（所有验证均在模拟桥接与单元/组件测试中完成）；
- 未改动托盘菜单与 P2 阶段的群聊读空气 / 自主开关 UI。

## 三、已知问题与下一步

- **已知问题**：Guard `QqEngine.cs` 当前在 `CardRow.Payload.summary` 中未直接携带 `request_id`（位于顶层 `Payload.request_id`），前端 `CardsPage.tsx` 已通过匹配 `qq.channel.status.pending_friend_requests` 中的 `card_id` 优雅兜底；后续若 Guard 在 `summary` 中补上 `request_id` 字段，前端将自动零额外请求直取。
- **下一步**：
  1. 与 `review/m9-qq-p1` / `master` 联调真实 Guard 管道 + `FakeOneBotServer` 端到端验证；
  2. 待 P2 落地群聊读空气与模型自主开关后，在 `QqChannelPanel.tsx` 扩展对应只读状态与配置项。
