# ADR-032 Guard 语义审查出锁、两段式核对与原子紧急停止

- 状态：建议（待总负责评审）
- 日期：2026-12-02
- 对应：总方案第 45 条；`docs/briefs/Guard-审查出锁.md`；`docs/handoff/M3.md`「修复轮」第 9 条
- 代码：`src/Xiansi.Guard/Engine/GuardEngine.cs`、`Pipeline.cs`、`Deletion.cs`、`Approvals.cs`、`Escalation.cs`、`FileTools.cs`、`Reconcile.cs`、`src/Xiansi.Guard/Storage/GuardDb.cs`、`src/Xiansi.Guard/Platform/Interfaces.cs`、`LlmSemanticReviewer.cs`

## 背景

M3 修复轮专项核查确认了 Guard 引擎单串行门（`GuardEngine._gate`）下同步调用语义审查的三重阻塞问题：
1. `GuardEngine.CallTool` 在整个调用期间持有 `_gate`，`request_delete_file` 同步调用 `ISemanticReviewer.Review`（普通 `delete` 最多 20 秒；带票据时串联 `ticket_delete` 最坏 40 秒）；
2. 审批管道上的 `emergency.stop` 必须等待同一把 `_gate`，导致紧急停止最多延迟 20–40 秒才生效；
3. Supervisor 控制通道的 `register` / `unregister` / 拒绝事件经 `RecordChannelEvent` 写审计时同样等待 `_gate`，拖住 `ctl_ack` 回复并阻塞后续控制消息读取。

## 决定

### 1. 语义审查移到 `_gate` 外，采用两段式执行与严格重新核对

`request_delete_file` 拆分为三步（仅持有 `_gate` 执行前后两段，审查段完全不持锁）：

1. **第一段（持 `_gate`）**：
   - 按原有顺序完成全部硬规则检查：工具登记与参数 schema、紧急停止/完整性锁/模式到期回落、熔断器、每分钟调用限流、游戏检查、路径规范化（词法/重解析点/最终路径/硬链接）、分区与动作矩阵（含自身文件与区根永远拒绝）。
   - 检查同一目标并发审查表 `_reviewsInProgress`：若目标路径与任何在途审查路径相同、或是其上级/下级目录（`ZoneMap.IsUnder(target, active) || ZoneMap.IsUnder(active, target)`），立即拒绝并返回可重试错误码 `review_in_progress`。
   - 自由区（`Z3Free`）走快照删除直接返回，不进入语义审查。
   - 检查 1 小时删除洪水熔断并登记 `delete_requests`，随后计算目标指纹、读取票据与近期 Guard 移动状态，记录不可变快照 `DeleteReviewSnapshot`：
     - `RawPath`、`FullPath`、`IsDirectory`、`Zone`、`BeyondZone`、`VerdictCode`；
     - `Fp`（卷序列号、文件 ID、大小、修改时间、内容/目录清单哈希）；
     - `Mode`、`ModeChangedAt`、`ModeExpiresAt`、`Phase1Now`；
     - `TicketId`、`TicketExisted`、`TicketRevoked`、`TicketUsedCount`、`TicketIssuedAt`、`TicketText`；
     - `WasRecentlyMovedTicket`。
   - 将 `FullPath` 加入 `_reviewsInProgress` 后立即释放 `_gate`。

2. **审查段（不持 `_gate`）**：
   - 同一请求的全部语义审查（普通 `delete` + 带票据时的 `ticket_delete`）**共享同一个 ≤20 秒的墙钟总预算**（`GuardEngine.MaxReviewBudgetSeconds = 20`，配置项 `GuardSettings.ReviewBudget` 若大于 20 秒一律截断到 20 秒）。
   - 新增扩展接口 `IBudgetedSemanticReviewer.ReviewWithBudget(request, maxDuration)`，由 `LlmSemanticReviewer` 实现，将底层 `HttpClient` / SDK 超时与剩余预算取较小值，确保带票据的二次调用不会再拖出额外 20 秒。
   - 对未实现该扩展接口的审查器（含测试替身），外层仍以剩余预算做硬等待边界，超时或异常一律按 `SemanticVerdict.Unsure`（失败即关闭）处理。
   - 审查期间若检测到原子紧急停止已置位，跳过第二次审查，直接进入作废路径。

3. **第二段（重新持 `_gate`）**：
   - 先复检硬规则：原子紧急停止标记、`TickMode()` + `ModeMachine.BlockReason`（完整性锁/紧急停止）、熔断器 `AnyTripped()`、游戏状态、重新路径规范化 `_norm.Resolve`、重新分区与 `ActionMatrix.Decide`、重新计算指纹 `ComputeFingerprint`。**凡当前硬规则会拒绝的情况（含目标被挪走、改成硬链接/重解析点、目录含链接、触发完整性锁/熔断/紧急停止），一律直接拒绝，不创建卡片、不消耗票据。**
   - 逐项核对快照与当前状态：模式（含 `ChangedAt` / `ExpiresAt`）、分区、规范化路径、文件/目录种类、指纹、票据存在性/撤销状态/已用次数/有效期、目标是否新近被 Guard 移动。
   - **单调更严原则（只严不松）**：
     - 任一项与快照不一致均标记 `changed_during_review`，绝不自动执行（不走票据、不走自动规则、不预隔离，亦绝不因配置被放宽为 `Z3Free` 而改走自由区直接快照删除），降级为带 `changed_during_review` 备注的待确认删除卡片并写入 `review_recheck_failed` 审计；
     - 若原票据本就无效/已撤销/已耗尽（第一段之前已如此），沿用既有 `ticket_rejected:*` 语义不破坏原有契约；仅当在审查期间发生变化时追加 `changed_during_review`。
   - 票据消耗与进入 `Executing` 状态、写意图日志合在同一个 SQLite 事务内，且动手前复检原子紧急停止标记；若在最后瞬间遇到紧急停止回滚，则退回 `used_count`，保证绝不重复消耗或空耗票据。
   - 无论正常完成、拒绝或异常，`finally` 必然从 `_reviewsInProgress` 移除该路径（由极小的叶锁 `_reviewTrackLock` 保护，防止泄漏）。

### 2. 原子紧急停止标记的语义与检查点

- **数据结构**：`GuardEngine._stopState`（`long`），bit 0 为紧急停止状态位，高 63 位为单调递增代号。
  - `emergency.stop` 经参数校验后，**在获取 `_gate` 之前**即通过 CAS（`SignalEmergencyStopAtomic`）原子置 bit 0 = 1 并递增代号，然后再获取 `_gate` 落盘 `mode_state` 与写审计。
  - `emergency.resume` 在持有 `_gate` 时先记录 `observedStop`，待 SQLite 事务提交成功后再以 `Interlocked.CompareExchange(ref _stopState, observedStop & ~1L, observedStop)` 清除停止位；若期间有新的 `emergency.stop` 进来，代号已递增，CAS 不会抹掉新停止信号。
- **持久化失败语义**：若 `emergency.stop` 写库或写审计/锚点抛出 `IOException` / `SqliteException`，捕获后向审批管道返回错误（`internal_error` 或 `audit_unavailable`），但**绝不清除 `_stopState` 的停止位**；内存仍保持紧急停止态，且 `ApMode` 在读库后同步合并原子停止态，防止期间 `mode.set(full_access)` 绕过。
- **立即生效路径（< 1 秒）**：
  - `CallTool` 入口对 `guard_status` 与普通工具均先走快速检查；即使 `_gate` 正被慢磁盘或回收子进程占用，`TryEnterGateOrStopped()` 也以 20ms 间隔感知停止标记并立即唤醒：
    - `guard_status`（唯一允许在停止/锁定期间查询状态的只读无参工具）无需等待 `_gate` 即返回 `emergency_stopped: true, mode: "Sandbox"`；
    - 其余全部 MCP 工具（含 `list_dir`、`stat`、`card_status`、`request_delete_file` 等）立即拒绝返回 `emergency_stopped` 并经独立审计锁记审计。
- **全部副作用执行点动手前检查**：
  1. `request_delete_file` 第二段执行与 `ExecuteCard`（入 `Executing` 事务前、事务内、`Rename`/`MarkDelete`/`RecycleVerified` 前、`PreQuarantine` 前）；
  2. 越权卡片执行 `ExecuteEscalation`（入 `Executing` 前、事务内、`def.Handler` 前）；
  3. 自动规则与批量确认 `ApBatchConfirm`（循环前与每张卡片前）；
  4. 维护任务 `ApMaintenance`、`RunScheduledMaintenance`、`PurgeSnapshots`（入口、每条提醒前、每个快照删除/回收前、每个日期目录清理前）；
  5. 启动对账 `Reconcile`（每条未完成意图前与清理遗留 `Executing` 前：若 `EmergencyStopped` 已置位，与 `IntegrityLocked` 一样跳过全部破坏性恢复动作，仅记录告警与审计）；
  6. 通用写盘包装 `RunWithIntent` 及 `ToolWriteText` 快照拷贝前。

### 3. 独立数据库与审计叶锁（解耦控制通道与 `_gate`）

- 由于 `guard.db` 以单连接 + `PRAGMA locking_mode=EXCLUSIVE` 打开，不能另开第二连接并发写库。
- 在 `GuardDb` 内部引入叶锁 `_sync` 与事务包装 `GuardTransaction`（`Begin()` 获取 `_sync` 直至 `Dispose()`，未 `Commit()` 时自动回调 `AuditLog.ClearPendingAnchor()` 清除未提交锚点）；所有 `Exec`/`Scalar`/`Query`、`AuditLog.Append`/`FlushAnchor`/`Verify`/`ResyncAnchor` 均受 `_sync` 保护，且事务后的 `_audit.FlushAnchor()` 全部移入 `using (var tx = _db.Begin())` 块内执行。
- **严格锁序**：`_gate` → `GuardDb._sync`（与 `_reviewTrackLock` 同为纯叶锁），`GuardDb` / `AuditLog` 绝不反向获取 `_gate`，从结构上杜绝死锁。
- **持锁时长**：所有长耗时外部/磁盘操作（语义审查、回收辅助子进程、大文件快照拷贝、目录清单哈希、快照恢复）均不在 SQLite 事务内执行，因此 `GuardDb._sync` 每次仅持有亚毫秒级。
- `GuardEngine.RecordChannelEvent` 不再获取 `_gate`，直接调用 `AuditNow` 经 `_sync` 同步落盘：
  - 控制通道的 `ping`、`register`、`unregister` 与非法行拒绝均在毫秒级写完审计并回发 `ctl_ack`；
  - 哈希链序号（`seq`）、`prev_hash` 与 `anchor.json` 严格顺序串行，不丢不乱；
  - 若写库或写锚点失败，异常原样抛出（`CallTool` 返 `audit_unavailable`，`ControlChannel` 不发成功回执），保持失败即关闭语义不变。

## 后果与权衡

- **正面**：慢审查期间 `emergency.stop`、`guard_status`、控制通道 `ctl_ack` 以及大脑的 `list_dir`/`stat` 全部在毫秒级（实测远低于 1 秒）响应；即使 `_gate` 被回收辅助进程或大文件拷贝占用，原子紧急停止与控制通道依然在 1 秒内生效；审查期间目标或状态任何变动都会被第二段拦截，不会产生 TOCTOU 漏洞或单次票据双花。
- **权衡**：回收辅助子进程、大文件快照拷贝、目录清单哈希与对账仍留在 `_gate` 内（见 `docs/handoff/Guard-审查出锁.md` 盘点），已经开始的单次底层操作无法中途强杀（避免半完成破坏文件一致性），期间审批管道上 `emergency.stop` 的回复会等待本次底层操作结束后落盘返回，但原子停止标记已经即时阻断一切后续新操作。
