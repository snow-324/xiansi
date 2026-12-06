# M9-QQ-2 交接文档：小群聊、单向隐私墙、社交记忆池与自主开关

- **分支**：`review/m9-qq-p2`（基于 `master` `949edb4`）
- **依据**：`docs/adr/ADR-048-QQ协议端选型与接入设计.md`（第 5.4、6.2–6.7、8 节）、`docs/handoff/M9-QQ-1-连接器与主人私聊.md`

---

## 一、本阶段做了什么

### 1. Guard 纯策略层（`src/Xiansi.Guard/Policy/Qq/QqP2Policy.cs`，100.0% 行与分支覆盖）
- **`NormalizeForOverlap` / `CheckOwnerPrivateOverlap`**：主人私聊单向隐私墙（ADR-048 第 5.4 节），剔除空白、标点与符号并统一大小写后，检测发往非主人目标（群/他人私聊）的文本与本周期读过的主人私聊原文是否存在连续 ≥12 字重合，命中即返回 `owner_private_overlap_blocked`；
- **`RelayL2InstructionPrompt`**：传话场景专用 L2 语义复核“传话模式”指令，仅允许转告主人明确交代的意思，严禁附带私聊其他细节；
- **`IsToolAllowedInTaintedQqCycle`**：受污染 QQ 周期工具硬收紧白名单，仅开放 `qq_recent_messages`、`qq_send_private`、`qq_send_group`、`qq_toggle`、`guard_status`、只读记忆查询与 Core 生命周期方法，硬拒文件读写、命令、删除、沙箱、浏览器、虚拟桌面与 B 站写操作/投稿；
- **`ApplyWaryTrust`**：`wary` 标记单调降信策略，`wary=true` 恒降级至 `wary_social`，绝不可提权或保持为 `owner`；
- **`EvaluateToggle`**：模型自主开关 `qq_toggle` 策略校验（理由必填；急停期间禁止开启）。

### 2. Guard 引擎与工具管线（`GuardTools.cs`、`Pipeline.cs`、`Approvals.cs`、`QqEngine.cs`）
- **受污染周期工具管线硬收紧**：
  - 登记 Core 专用 MCP 方法 `qq.channel.cycle_begin({ wake_batch_id })` 与 `qq.channel.cycle_end()`（审批管道一律拒之门外）；Guard 亲自核验收件箱批次，凡含非主人消息或批次无效即失败关闭标记该会话受污染；
  - 在 `Pipeline.cs` `CallTool` 入口层强制拦截，命中非白名单工具直接拒绝（`tainted_qq_cycle_tool_forbidden`）并写入审计；
- **主人私聊单向隐私墙与 L2 传话模式**：
  - 周期内经 `wake_batch_id` 或 `qq_recent_messages` 读过主人私聊后，向非主人目标发送时强制执行连续 ≥12 字归一化重合拦截并记审计（`qq_privacy_wall_blocked`，绝不记正文）；
  - 复用 `IOutboundPrivacyFirewall`（未修改 `OutboundPrivacyFirewall` 现有实现）并在传话场景额外经 `ISemanticReviewer` 执行 L2 “传话模式”复核（Fail-Closed）；
- **模型自主开关 `qq_toggle`**：
  - 在 `GuardTools.cs` 登记 `qq_toggle({ enabled: boolean, reason: string })`；
  - 仅切换运行期收发开关（暂停时忽略入站帧、拒绝出站 `qq_paused_by_toggle`），绝不修改 `qq.json` 安全配置与群白名单；急停期间强制禁止开启（`emergency_stopped`）；全量写入审计（`qq_toggled` / `qq_toggle_denied`）；`qq.channel.status` 新增返回 `enabled` 字段。

### 3. Core 侧能力（`src/Xiansi.Core/Qq/**`、`Memory/**`、`Brain/**`、`Cycles/**`、`Wake/**`）
- **小群合批器（`GroupDebouncer`）+ 读空气（`GroupAirReader`）**：
  - 群聊合批：安静 3 秒 / 最长等待 10 秒 / 攒满 20 条（全可配置，计时走 `TimeProvider`），不设最小唤醒间隔与发言条数上限；纯图片且无 `@`（`wake=false`）不触发唤醒；
  - 被 `@` 或叫名字（可配置昵称表，默认 `["哈基米", "闲思"]`）：只等 1.5 秒让对方连发完，标 `SkipAirRead=true` 直接跳过读空气进入主周期；
  - 普通白名单群消息：先交给 `triage` 档模型做读空气判断（默认不说话；仅被追问、明确问意见、话题强相关时判要回）；
  - `CoreRuntime.SubmitChannelMessage` 与 `QqInboxPoller` 支持非主人群/私聊唤醒，游戏期间同样允许唤醒并受预算闸门（`autonomousGate`）约束。
- **单向隐私墙（Core 侧）+ 跨会话记忆召回（`QqContextAssembler`、`CjkSearch.cs`、`BrainDecider.cs`）**：
  - `MemorySearchEngine` 新增 `memory_privacy_tags` 与 `MemorySearchOptions.ExcludeOwnerPrivateQq`，为群聊或非主人私聊召回时硬排除一切来源为主人私聊（`channel=qq` 且 `trust=owner` 或主人私聊情节）的记录；主人私聊周期可正常召回群聊与他人私聊记忆；
  - `QqContextAssembler` 仅注入当前会话近期原始消息（群 ≤50 条、私聊 ≤30 轮，可配置，严格过滤其他会话原始对话），其他会话以当前批次话题与说话人为检索词从记忆系统召回 **≤5 条、总计 ≤600 字**。
- **QQ 一人一档社交记忆池（`QqProfileStore`）+ `profiles.db` 通用只读迁移器（`AstrBotProfileMigrator`）**：
  - 在 Core SQLite 建立 `qq_profiles` / `qq_profile_facts`（昵称、事实、梗、印象、`wary` 标记），上下文组装为当前说话人与被 `@` 的人各注入 **≤8 条事实**，`wary` 只降信（`wary_social` + 谨慎防套话提醒）绝不提权；
  - 池中外部社交新条目一律标污，经 `StageSocialObservation` 进入 `memory_staged_promotions` 等待主人手动勾选升格；
  - `AstrBotProfileMigrator.ImportReadOnly` 以严格只读模式导入旧 `astrbot_plugin_id_memory` `profiles.db`（测试仅用合成 SQLite 夹具，绝不触碰真实 `D:\缓存\AstBot`）。
- **大脑工具同步登记**：在 `BrainTools.cs` 与 `Provenance.cs` 同步登记 `qq_toggle` 及 QQ 工具来源。

---

## 二、本阶段没做什么

- 表情包按哈希发送（`qq_send_meme`）、看图、语音转文字（P3）；
- 签名、QQ 资料、QQ 空间（P4）；
- Shell 控制台渠道页 UI 交互（后续前端阶段）。

## 三、已知问题与下一步

- **已知问题**：`qq_toggle` 当前为进程运行期开关（重启后默认恢复开启），若后续需要持久化“暂停 QQ”状态，可在前端渠道页对接时决定是否写入 `qq.json`。
- **下一步**：
  1. 在 Shell 控制台渠道页对接 `qq.channel.status` 新增的 `enabled` 字段与 `memory_staged_promotions` 中 `platform=qq` 的社交档案审核升格；
  2. 推进 M9-QQ-3（表情包按哈希发送、看图、引用回复与 CPU-only 语音转文字）。
