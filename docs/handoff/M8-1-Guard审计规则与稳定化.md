# M8-1 交接：Guard 审计/规则接口与决策 50 协作取消

> - **日期**：2026-12-04
> - **分支**：`review/m8-1`（基于最新 `master` `88df33c`）
> - **依据**：`AGENTS.md`、`docs/00-项目总方案.md`（第 15 节、第 17 节、决策 50）、`docs/adr/ADR-046-M8完整界面与七天稳定化.md`
> - **隔离边界**：严格遵守 M8-1 文件红线，未修改 `src/Xiansi.Core/**`、`src/Xiansi.Supervisor/**`、`src/Xiansi.Shell/**`、`ui/**` 及 `docs/00-项目总方案.md`。

---

## 一、交付清单

| 路径 | 类型 | 说明 |
|---|---|---|
| `docs/adr/ADR-046-M8完整界面与七天稳定化.md` | 新建 | M8 架构决策、统一 9 个前后端契约、决策 50 协作取消改造方案与 7 天无人值守长跑监控规范 |
| `src/Xiansi.Guard/Engine/AuditAndRuleApprovals.cs` | 新建 | 审批管道 `audit.list`、`rules.list`、`rules.set_enabled`、`rules.delete` 实现；含 ISO-8601 严格校验、递归字段/正则双重脱敏、`DisplaySanitizer` 清洗、命中计数持久化及 `ADR-036` 提权确认接入 |
| `src/Xiansi.Guard/Engine/Approvals.cs` | 修改 | 登记 `audit.list`、`rules.set_enabled`、`rules.delete` 严格 `ArgSchema`；`Approve` 捕获 `OperationCanceledException` 返回明确取消/急停码；`PurgeSnapshots` 接入 `EmergencyStopToken`；`rules.disable` 同步更新 `updated_at` |
| `src/Xiansi.Guard/Storage/GuardDb.cs` | 修改 | `auto_rules` 表安全增量迁移补齐 `updated_at`、`hit_count`、`last_hit_at` 列 |
| `src/Xiansi.Guard/Engine/GuardEngine.cs` | 修改 | 维护受轻量锁保护、与 `EmergencyStop` 联动的 `CancellationTokenSource`（`SignalEmergencyStopAtomic` 置位立即 `Cancel()`，`ClearEmergencyStopIfUnchanged` 恢复后原子重建，`Dispose` 安全释放） |
| `src/Xiansi.Guard/Platform/Win32.cs` | 修改 | `IoCodes` 新增 `operation_cancelled` 稳定取消状态码 |
| `src/Xiansi.Guard/Platform/Interfaces.cs` | 修改 | `IGuardFileSystem`（`HashContent`/`HashDirectoryManifest`/`CopyTo`）与 `IRecycleBin`（`RecycleVerifiedCancellable`）通过默认接口方法重载引入 `CancellationToken`，零破坏兼容所有既有测试替身 |
| `src/Xiansi.Guard/Platform/Win32FileSystem.cs` | 修改 | `CopyTo` 每 80 KiB 分块检查取消并在 `finally` 中通过 `Win32.MarkDelete` 清理未完成目标文件；`HashContent` 每 256 KiB 分块检查取消（覆盖无 USN 卷全量哈希）；`HashDirectoryManifest` 递归遍历逐项检查取消 |
| `src/Xiansi.Guard/Platform/ShellRecycleBin.cs` | 修改 | `RecycleVerifiedCancellable` / `RunHelperRaw` 使用链接取消令牌叠加超时等待子进程退出，取消时立即 `proc.Kill(entireProcessTree: true)`（配合 JobObject `KILL_ON_JOB_CLOSE` 兜底）并抛出 `OperationCanceledException` |
| `src/Xiansi.Guard/Engine/FileTools.cs` | 修改 | `ToolWriteText` 大文件快照拷贝接入 `EmergencyStopToken` 并在取消/异常时清理未完成快照文件与空槽位目录；`ToolMove` 目录哈希接入 `EmergencyStopToken` |
| `src/Xiansi.Guard/Engine/Deletion.cs` | 修改 | `SnapshotDelete`/`FingerprintOf`/`ExecuteCard` 接入 `EmergencyStopToken`；自动规则命中时递增 `hit_count` 与 `last_hit_at`；回收等待被取消时安全回滚卡片至 `Pending`、退回票据计数、关闭意图日志并记 `card_execute_cancelled` 审计 |
| `src/Xiansi.Guard/Engine/Escalation.cs` | 修改 | 越权快照计算目录清单与内容哈希接入 `EmergencyStopToken` |
| `src/Xiansi.Guard/Engine/Pipeline.cs` | 修改 | `CallToolCore` 捕获 `OperationCanceledException` 返回明确取消/急停状态码；`NoteError` 排除 `operation_cancelled` 防止自激 `repeated_error` 熔断 |
| `tests/Xiansi.Guard.Tests/Adversarial/M81AuditRulesAndCancellationTests.cs` | 新建 | 9 个单元与对抗测试，覆盖 `audit.list` 分页/筛选/无效参数/脱敏/断链检测、`rules.*` 契约与 `ADR-036` 提权确认（无令牌/低 IL/跨用户/参数篡改/删除不存在规则）、急停联动令牌重建、大文件快照拷贝取消与临时文件清理、目录哈希取消、回收等待取消回滚 |
| `docs/handoff/M8-1-Guard审计规则与稳定化.md` | 新建 | 本交接文档 |

---

## 二、4 个 Guard 审批管道契约实现要点

1. **`audit.list`（只读）**
   - 入参：`limit`（`1..200`，默认 `50`）、`offset`（`>=0`，默认 `0`）、`action`（`<=64`）、`outcome`（`<=64`）、`since`（严格 ISO-8601）。
   - 出参：`{ ok, total, chain_head_seq, chain_head_hash, chain_intact, items: [{ seq, timestamp, actor, action, outcome, detail_summary, entry_hash }] }`，按 `seq DESC` 倒序分页。
   - 安全：`detail_summary` 对 JSON 敏感键名（`api_key`/`secret`/`token`/`password`/`nonce`/`proxy_url` 等）与敏感模式（`sk-...`/`ghp_...`/`Bearer ...` 等）执行双重脱敏，并经 `DisplaySanitizer` 清洗；大脑侧 MCP 调用返回 `unknown_tool`。
2. **`rules.list`（只读）**
   - 入参：`{}`。
   - 出参：`{ ok, items: [{ rule_id, name, tool, scope, enabled, created_at, hit_count, last_hit_at }], rules: [...] }`（`items` 包含启用与停用全量规则及命中统计，`rules` 保持对既有 `TicketAndRuleTests` 的向下兼容）。
3. **`rules.set_enabled`（高敏安全配置）**
   - 入参：`{ rule_id: string(1..128), enabled: boolean, action_id?: string(1..64) }`。
   - 门禁：依次通过 `EnsureBaselineIntactBeforeConfigWrite` 与 `CheckElevatedConfirmation("rules.set_enabled", ..., paramsHash)`；事务内更新 `auto_rules` 并写 `rule_enabled_changed` 审计 + `FlushAnchor` + `EmitCheckpoint`。
   - 出参：`{ ok, rule_id, enabled, updated_at }`；不存在时返回 `rule_not_found`。
4. **`rules.delete`（高敏安全配置）**
   - 入参：`{ rule_id: string(1..128), action_id?: string(1..64) }`。
   - 门禁：同 `rules.set_enabled`；事务内删除规则并写 `rule_deleted` 审计 + `FlushAnchor` + `EmitCheckpoint`。
   - 出参：`{ ok, rule_id, deleted, updated_at }`；不存在时返回 `rule_not_found`。

---

## 三、测试与交付硬门槛实测结果（2026-12-04）

| 检查项 | 结果 | 实测数据 |
|---|---|---|
| `.\scripts\build.ps1` | **PASS** | 0 个警告，0 个错误 |
| `Xiansi.BinScan` | **PASS** | 已扫描 91 个二进制文件；**未放行命中 0 条**（已放行第三方 H.NotifyIcon 2 条） |
| `Xiansi.Guard.Tests` | **PASS** | **1037 / 1037 通过**，0 失败，6 跳过（默认跳过的真实回收站与非开发者模式符号链接测试）；含新增 M8-1 9 个用例全绿 |
| `Xiansi.Guard.RedTeam.Tests` | **PASS** | **240 / 240 通过**，0 失败，0 跳过（`-maxthreads 2` 下 19.55s 全绿；首次高并发运行中亦 240/240 全绿） |
| `Xiansi.BinScan.Tests` | **PASS** | **31 / 31 通过**，0 失败 |
| `Xiansi.Guard.Policy` 覆盖率 | **PASS** | **100.0% (19698/19698) 行覆盖**，**100.0% (11358/11358) 分支覆盖** |
| `Xiansi.Guard.Engine` 覆盖率 | 记录 | 85.5% (11462/13404) 行覆盖，73.5% (3388/4610) 分支覆盖 |
| 合规红线 | **PASS** | 全程零 UAC；仅使用 `D:\Xiansi\_spike\m1-tests` 临时目录与回收站替身，未触碰真实桌面、下载或回收站 |

---

## 四、没做什么、已知问题与下一步

- **未改动范围**：严格遵循 M8-1 边界，未触碰 `src/Xiansi.Core/**`、`src/Xiansi.Supervisor/**`、`src/Xiansi.Shell/**`、`ui/**`。
- **已知观察**：`Xiansi.Guard.RedTeam.Tests` 在默认全核并行运行时，偶发因多个 PowerShell 5.1 AST 解析子进程冷启动争抢 CPU 触发既有 3000ms 解析超时（`-maxthreads 2` 下 240/240 稳定 19.55s 全绿），属宿主机并发冷启动波动，与本次改动无关。
- **下一步**：
  1. 合并 `review/m8-1` 至 `master`；
  2. 进入 M8-2（Shell 白名单扩展与 Core 记忆/游戏/成果契约）与 M8-3（React 完整界面对接）。
