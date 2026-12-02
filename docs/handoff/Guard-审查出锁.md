# Guard 交接说明：语义审查出锁、原子紧急停止与控制通道解耦

- 日期：2026-12-02
- 执行会话：Gemini，工作树 `.claude/worktrees/guard-review-lock`，分支 `agy/guard-review-lock`（基于 `0b21086`，**未执行任何 git 写操作**）
- 简报：`docs/briefs/Guard-审查出锁.md`（对应总方案第 45 条、`docs/handoff/M3.md`「修复轮」第 9 条）
- 新 ADR：`docs/adr/ADR-032-Guard语义审查出锁与原子紧急停止.md`
- 同步修订：`docs/security/threat-model-M1.md`

---

## 一句话结论

`request_delete_file` 的语义审查已移至 `GuardEngine._gate` 锁外，采用「第一段持锁检查并快照 → 锁外审查（普通与带票据共享 ≤20 秒总预算）→ 第二段重新持锁逐项核对（失败即关闭、只严不松）」两段式架构；`emergency.stop` 先无锁 CAS 原子置位停止标记、全部副作用执行点动手前复检；`GuardDb` / `AuditLog` 拆出独立叶锁使控制通道 `ctl_ack` 不再等待 `_gate`。**未改动 `Policy/` 下任何文件、未修改或放宽任何既有测试、未动 RT-16 范围及 Core/Supervisor/Shell/UI、未下载新包、未读任何真实 Key、未碰真实桌面/下载/回收站。**

---

## 改了什么与对应测试

| 条目 | 改动内容 | 修改/新增文件 | 对应测试 |
|---|---|---|---|
| **1. 语义审查出锁（两段式 + 重新核对）** | `CallTool` 对 `request_delete_file` 走 `CallRequestDeleteTwoPhase`：第一段持 `_gate` 完成全部硬规则（参数/模式/熔断/限流/游戏/路径/分区/动作矩阵/自身文件/删除洪水）、计算指纹、读票据与近期 Guard 移动记录并保存 `DeleteReviewSnapshot`，释锁后在锁外审查；第二段重新持 `_gate` 逐项重算与比对，硬规则现在拒绝的直接拒绝，快照不一致的一律降级为带 `changed_during_review` 备注的待确认卡片（只严不松，绝不放宽为自由区直接删除或自动执行） | `src/Xiansi.Guard/Engine/Pipeline.cs`、`src/Xiansi.Guard/Engine/Deletion.cs`、`src/Xiansi.Guard/Engine/GuardEngine.cs` | `ReviewLockAdversarialTests`：`Target_content_modified_*`、`Target_replaced_with_another_file_*`、`Target_moved_away_*`、`Target_turned_into_hard_link_*`、`Target_replaced_with_directory_*`、`Mode_switch_*`、`Integrity_lock_triggered_*`、`Zone_relaxed_to_free_*`、`Breaker_tripped_*`、`Ticket_used_by_another_request_*`、`Ticket_revoked_*`、`Reviewer_pass_never_overrides_hard_rule_denial`；`ReviewLockRedTeamTests`：`Replacing_file_with_junction_or_dir_containing_junction_*`、`Guard_move_onto_target_*` |
| **2. 同一目标及上下级并发防重** | 以独立叶锁 `_reviewTrackLock` 保护 `_reviewsInProgress`，第一段按 `ZoneMap.IsUnder(target, active) \|\| ZoneMap.IsUnder(active, target)` 双向排斥同路径、上级目录与下级目录，命中立即返回可重试错误码 `review_in_progress`；票据 `used_count` 在入 `Executing` 同一 SQLite 事务内原子递增 | `src/Xiansi.Guard/Engine/GuardEngine.cs`、`src/Xiansi.Guard/Engine/Deletion.cs` | `ReviewLockAdversarialTests`：`Concurrent_single_use_ticket_on_same_target_executes_once_and_consumes_ticket_once`、`Concurrent_delete_ancestor_and_descendant_paths_return_review_in_progress`；`ReviewLockRedTeamTests`：`Parallel_race_for_single_use_ticket_on_same_target_never_double_executes` |
| **3. 带票据共享 ≤20 秒总预算** | 同一删除申请的全部审查（`delete` + `ticket_delete`）共享同一个 ≤20 秒墙钟总预算（`MaxReviewBudgetSeconds = 20`）；新增扩展接口 `IBudgetedSemanticReviewer.ReviewWithBudget` 并在 `LlmSemanticReviewer` 实现按剩余预算截断超时；外层 `InvokeReviewerBounded` 对任意 `ISemanticReviewer` 兜底硬等待截断，超时或异常一律返回 `Unsure` | `src/Xiansi.Guard/Platform/Interfaces.cs`、`src/Xiansi.Guard/Platform/LlmSemanticReviewer.cs`、`src/Xiansi.Guard/Engine/Deletion.cs` | `ReviewLockAdversarialTests.Ticketed_request_total_review_time_is_capped_at_20_seconds`；既有 `Xiansi.M3.Tests.SemanticReviewerTests`（45/45 含 20s 截断实测） |
| **4. 原子紧急停止与全副作用点守卫** | `Approve("emergency.stop")` 经 schema 校验后在获取 `_gate` 之前以无锁 CAS 置位 `_stopState`（bit 0 + 63 位单调代号）防并发 `resume` 抹除；持久化失败时报错并保持停止态；`CallTool` 经快速路径 + `TryEnterGateOrStopped()`（20ms 唤醒）让 `guard_status` 在 <1 秒显示已停止、其余全部工具立即拒并返回 `emergency_stopped`；在第二段执行、`ExecuteCard`、`PreQuarantine`、`ExecuteEscalation`、`ApBatchConfirm`、自动规则、`ApMaintenance`/`RunScheduledMaintenance`/`PurgeSnapshots`、`Reconcile`、`RunWithIntent`、`ToolWriteText` 快照前全部检查停止标记；在途审查结果一律作废、不执行、不消耗票据；`ApIntegrityVerify` 检出篡改立即触发 `LockIntegrity` | `src/Xiansi.Guard/Engine/GuardEngine.cs`、`Approvals.cs`、`Pipeline.cs`、`Deletion.cs`、`Escalation.cs`、`FileTools.cs`、`Reconcile.cs` | `ReviewLockAdversarialTests`：`Slow_review_does_not_block_emergency_stop_control_channel_or_other_tools_and_voids_in_flight_delete`、`Emergency_stop_blocks_escalation_autorule_maintenance_and_reconcile`、`Emergency_stop_stays_active_and_returns_error_when_persistence_fails`、`Emergency_stop_and_control_channel_respond_within_1s_even_when_gate_is_held_by_recycle` |
| **5. 控制通道与独立数据库/审计叶锁** | `GuardDb` 增加内部叶锁 `_sync` 与 `GuardTransaction`（严格锁序 `_gate → _sync`），事务回滚自动清理 `_pendingAnchor`，并将 `Escalation.cs` 中两处 `FlushAnchor` 移回事务锁作用域内；`AuditLog` 全部读写与 `Verify`/`ResyncAnchor` 受 `_sync` 保护；`RecordChannelEvent` 不再拿 `_gate`，直接经 `_sync` 写审计，控制通道 `ping`/`register`/`unregister` 与拒绝事件在 <1 秒回复 `ctl_ack`，写不进去时异常原样抛出维持失败即关闭 | `src/Xiansi.Guard/Storage/GuardDb.cs`、`src/Xiansi.Guard/Engine/GuardEngine.cs`、`src/Xiansi.Guard/Engine/Escalation.cs` | `ReviewLockAdversarialTests`：`Slow_review_does_not_block_...`、`Emergency_stop_and_control_channel_respond_within_1s_...`、`Concurrent_channel_and_engine_audit_writes_preserve_hash_chain_and_fail_closed`；既有 `Xiansi.Supervisor.Tests.ControlChannelTests` |

---

## 第 4 条：其他长时间持 `_gate` 操作盘点

本轮未将以下磁盘/子进程操作移出 `_gate`（避免引入跨步文件状态竞争），但已叠加原子停止标记与独立审计叶锁，逐项盘点如下：

| 操作 | 代码位置与触发入口 | 最长可能持 `_gate` 时长 | 已经开始的操作能否中途停下来 | 停不下来会怎样（对文件安全、紧急停止、控制通道的影响） |
|---|---|---|---|---|
| **1. 回收辅助子进程**（`ShellRecycleBin.RecycleVerified` / `RunHelperRaw`） | `Engine/Deletion.cs`（`ExecuteCard`：`cards.confirm`、`batches.confirm_all`、票据/自动规则执行）；`Engine/Approvals.cs`（`PurgeSnapshots` 清理非自由区到期快照）；`Platform/ShellRecycleBin.cs:45,152` | **单次最长 60 秒**（`ShellRecycleBin._timeout = TimeSpan.FromSeconds(60)` 进程硬超时 + 预检目录树遍历 `WalkForPrecheck`）。批量确认（最多 200 张）与快照清理已在每项之间检查停止标记，故触发紧急停止后仅剩当前正在跑的那 1 项（≤60 秒） | **不能中途停**（一旦已拉起 `recycle-helper` 调用 COM `IFileOperation.PerformOperations`，不会中途强杀该单次调用；但批处理/循环中的后续项会立即停止） | **文件影响**：当前已启动的那 1 个文件/目录可能继续完成移入回收站（可从回收站恢复），或超时被强杀并按未证实删除告警（`DeletedUnverified`）；强杀 COM 过程反而更容易留下半移动状态，故不强杀单次执行更稳妥。<br>**对紧急停止与通道**：原子停止标记已无锁生效 → `guard_status` <1s 显示已停止、后续一切 MCP 工具 <1s 被拒、控制通道 `ctl_ack` 经 `_sync` <1s 返回；**仅审批管道上 `emergency.stop` 本身的回包**会等待当前单次回收结束（≤60 秒）完成 SQLite 持久化后再返回 |
| **2. 大文件快照拷贝**（`Win32FileSystem.CopyTo`） | `Engine/FileTools.cs:229`（`ToolWriteText`：改写自由区或获批越权改写非自由区文件，文件大小 ≤ `SnapshotMaxBytes` 默认 1 GiB）；`Platform/Win32FileSystem.cs:349-368` | 80 KiB 分块流式拷贝 + `FlushToDisk`，上限 1 GiB。NVMe SSD 约 **0.5–3 秒**，SATA SSD 约 **2–6 秒**，机械硬盘或高负载磁盘约 **10–25 秒** | **拷贝循环本身不会中途中断**；但拷贝完后紧接着进入 `RunWithIntent` 之前会检查 `ThrowIfEmergencyStopped()`，**真正的目标文件原地覆盖会被立即阻止** | **文件影响**：目标原文件**零改动**（只多出一份只读备份快照在快照区，无数据丢失风险）。<br>**对紧急停止与通道**：同上，原子停止标记与控制通道 <1s 生效，仅 `emergency.stop` 审批回包等待本次拷贝完成落盘 |
| **3. 越权目录移动时的内容哈希（及同类目录/大文件哈希）**（`HashDirectoryManifest` / `HashContent`） | `Engine/Escalation.cs:94,102`（生成/复核越权卡片）；`Engine/FileTools.cs:289`（`ToolMove` 目录移动）；`Engine/Deletion.cs:248,264-274`（自由区删目录、两段式删除指纹）；`Engine/Approvals.cs:461`（`PurgeSnapshots` 自由区目录快照，`maxEntries = int.MaxValue`）；`Platform/Win32FileSystem.cs:201-295` | **无 USN 日志的卷（如本机 D 盘）上 >64 MiB 文件退回全量 SHA-256**：单个 10 GB 文件约 **20–50 秒**；含 `DirManifestMax = 10,000` 个文件的目录（`PurgeSnapshots` 自由区目录甚至不设条目上限）可能持锁 **数秒至数分钟**；且越权目录移动批准执行时会在 `VerifyApproved` 与 `ToolMove` 各算一遍清单哈希（共 2 遍） | **不能中途停**（`Walk` / `HashRange` 循环内未检停止位）；但它们是**纯只读操作**，哈希结束后进入 `RunWithIntent` / `Directory.Delete` / `ExecuteCard` 前均会检停止标记并立即阻止真正改动 | **文件影响**：**零磁盘副作用**（仅只读扫描与哈希，不会移动、改写或删除任何文件）。<br>**对紧急停止与通道**：原子停止标记与控制通道 <1s 生效；`emergency.stop` 的审批管道持久化回包会等本次哈希返回后完成 |
| **4. 启动对账**（`Reconcile`：`RestoreFromSnapshot` / `RecycleBin.Contains`） | `Engine/GuardEngine.cs:173`（仅在 `GuardEngine.Startup()` 阶段运行）；`Engine/Reconcile.cs:15-225` | 每条未完成 `WriteInPlace` 的快照流式恢复（≤1 GiB + `FlushToDisk`）约 **1–25 秒**；每条未完成 `Recycle` 扫描 `$Recycle.Bin\<SID>\$I*` 通常 **<0.1 秒**（回收站数万项时可达 **1–5 秒**） | `Startup()` 在命名管道与控制通道启动**之前**完成，运行期不会收到新的 `emergency.stop`；若上次崩溃前已持久化 `EmergencyStopped = true`，`Startup()` 先恢复原子停止位，`Reconcile` 在每条意图前检查停止位并**完全跳过一切破坏性恢复动作**（不删临时文件、不覆盖恢复快照、不改卡片状态，仅告警与审计） | **文件影响**：紧急停止态重启不做任何破坏性恢复，零误伤；正常崩溃恢复按意图安全回滚/补完。启动期间若对账耗时长，仅延迟 `guard ready` 就绪时间 |
| **5. 附带盘点：维护任务与批量确认循环**（`ApMaintenance` / `PurgeSnapshots` / `ApBatchConfirm`） | `Engine/Approvals.cs:132,407,428`；`Engine/GuardEngine.cs:313` | 理论上与到期快照数 / 批内卡片数（≤200）成正比 | **项与项之间可立即停**（循环每轮动手前检查 `IsEmergencyStoppedFast()`）；仅当前已进入单次 `RecycleVerified` 或 `HashDirectoryManifest` 的那 1 项需等该单次调用返回 | 已触发停止后绝不会继续处理下一张卡片或下一个快照，最坏等待时间收敛为单次项操作上限（≤60 秒或单次目录哈希时长） |

---

## 测试结果汇总

所有测试均在本机 PowerShell 下先执行 `. .\scripts\env.ps1` 后运行，全程离线、零新包、零真实模型与零真实 Key，新增测试临时文件仅落于 `D:\Xiansi\_spike\review-lock-*\` 并已全部自动清理。

### 1. `.\scripts\test.ps1`（Guard 单元测试 + 红队测试 + Coverlet 覆盖率）

| 项目 / 指标 | 结果 | 说明 |
|---|---|---|
| 解决方案构建（16 项目）+ RedTeam 构建 | **0 警告 0 错误** | — |
| `Xiansi.Guard.Tests` | **440 通过 / 6 跳过 / 1 环境失败**（总计 447，含新增 21 个 `ReviewLockAdversarialTests` 全绿） | **唯一失败（已知隔离桌面环境失败）**：`PipeChannelTests.Process_inside_mxc_container_cannot_open_either_pipe`（无头隔离桌面下 MXC 容器探针退出码 `-1073741502` / `STATUS_DLL_INIT_FAILED`）。<br>6 项跳过：5 项 `RealRecycleBinIntegrationTests`（默认跳过，不碰真实回收站）+ 1 项 `LinkTests.Symbolic_links_are_rejected`（账户无符号链接特权）。 |
| `Xiansi.Guard.RedTeam.Tests` | **36 通过 / 0 失败 / 3 跳过**（总计 39，含新增 3 个 `ReviewLockRedTeamTests` 全绿） | 3 项跳过为既有保留断言（`RT16` 2 项、`RT12b` 1 项）。 |
| **策略核心覆盖率**（`Xiansi.Guard.Policy`） | **行 100.0%（1774/1774），分支 100.0%（1350/1350）** | **达到 100% 要求**（`scripts/coverage_summary.py` 校验通过）。 |
| Guard 整体覆盖率（不含 CsWin32） | 行 75.5%（9354/12386），分支 73.4%（3788/5158） | 其中 `Engine` 行 89.2% / 分支 82.8%，`Storage` 行 85.9% / 分支 76.5%。 |

### 2. `.\scripts\test-m3.ps1 -All`（M3 全部 + M2 全部）

| 测试项目 | 结果 | 说明 |
|---|---|---|
| `Xiansi.M3.Tests` | **45 / 45 全绿**（22.05s） | 含 `SemanticReviewerTests` 全部用例（硬规则压过 `Pass`、提示注入拦截、20 秒超时截断、费用同步）零回归 |
| `Xiansi.Common.Tests` | **52 / 52 全绿**（0.88s） | 零回归 |
| `Xiansi.Core.Tests` | **88 / 88 全绿**（4.38s） | 零回归 |
| `Xiansi.Shell.Tests` | **19 / 20 通过，1 项环境失败**（5.12s） | **已知隔离桌面环境失败**：`ShellUiSelfTest.Selftest_creates_tray_and_webview_offscreen_and_exits_zero`（返回码 1，隔离桌面无交互托盘） |
| `Xiansi.Supervisor.Tests` | 首跑 118 / 119（`EndToEndTests.Random_kill_storm_...` 第 1 轮出现一次闹钟采样时序抖动）；**同参数（`seed=20261202`、`rounds=8`）单独复跑 `EndToEndTests` 9 / 9 全绿（91.54s）** | 包含全部 `ControlChannelTests` 与真实四进程端到端/强杀风暴测试 |

---

## 已知问题与局限

1. **已启动的单次长持锁底层操作无法中途强杀**：如第 4 条盘点所示，单次 `recycle-helper`（≤60s）、大文件快照拷贝（≤1 GiB）或无 USN 卷的大目录/大文件全量哈希一旦已经开始执行，会完成该单次调用后释放 `_gate`；期间原子停止标记已即时生效（`guard_status` 显示已停止、后续 MCP 工具立即被拒、控制通道 `ctl_ack` <1s 返回），仅 `emergency.stop` 在审批管道上的持久化回包会等待本次底层操作结束。若后续 M5/M7 需要连 `HashDirectoryManifest`/`CopyTo` 也能毫秒级中断，可在 `IGuardFileSystem` 内部传停止回调/取消令牌。
2. **越权目录移动批准执行时仍计算两次目录清单哈希**：`VerifyApproved` 与 `ToolMove` 各自调用一次 `HashDirectoryManifest`（与 M1 修复轮一致），大目录时会放大单次 `_gate` 占用时间，留待后续优化合并。
3. **`guard_status` 在紧急停止/完整性锁定时改为允许只读返回**：原先 `Pipeline.cs` 在 `ModeMachine.BlockReason` 处将 `guard_status` 一并拦截；按本轮简报第 2 条指标（「以 `guard_status` 显示已停止、后续工具调用被拒为准」），现允许无参只读的 `guard_status` 返回状态，其余全部 10 个工具继续严格拒绝。
4. **隔离桌面两项已知环境失败与 1 次强杀风暴偶发抖动**：`PipeChannelTests.Process_inside_mxc_container_cannot_open_either_pipe` 与 `ShellUiSelfTest.Selftest_creates_tray_and_webview_offscreen_and_exits_zero` 为无头/隔离桌面环境固有失败；`ChaosTests.Random_kill_storm` 第 219 行在闹钟触发与下一轮重设间隙偶发采到 0 个 `pending` 闹钟（同种子复跑已 9/9 全绿，本轮按约束未改 `Supervisor`/`Core` 测试）。

---

## 下一步与需要用户配合的事项

1. **总负责评审与合并**：
   - 评审 `docs/adr/ADR-032-Guard语义审查出锁与原子紧急停止.md`、修订后的 `docs/security/threat-model-M1.md` 及本交接文档；
   - 本工作树未做任何 git 写操作（未 `git add`/`commit`/`push`），待确认后按安排执行提交与合入（与并行分支 RT-16 零文件冲突）。
2. **交互式桌面复跑（可选）**：在正常交互式桌面下复跑一次 `.\scripts\test.ps1` 与 `.\scripts\test-m2.ps1`，确认上述两项隔离桌面环境用例（MXC 管道测试、Shell 托盘自检）同样通过。
3. **真实回收站集成测试（仍保持默认跳过）**：`RealRecycleBinIntegrationTests` 需用户明确同意后才可设 `XIANSI_REAL_RECYCLE=1` 运行。
