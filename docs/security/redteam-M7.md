# 闲思 M7 红队报告：全权限模式与服务化独立安全复核

- 日期：2026-12-03
- 执行：M7 独立红队会话（仅读代码与文档，严禁修改任何产品代码）
- 复核基准：`master` 提交 `83669c9`（涵盖 M7-1 命令分类器、M7-2 审计链与见证、M7-3 命令执行与服务化接入、M7-4 其余进程加固与安装打包）
- 依据：`AGENTS.md`、`docs/briefs/M7-总览.md`、`docs/briefs/M7-红队.md`、`docs/adr/ADR-035` 至 `ADR-039`
- 实跑环境：Windows 11 / `.NET 10.0.15`（`Xiansi.Guard.RedTeam.Tests` 构建 **0 警告 0 错误**，全程普通权限、零 UAC、零新增 NuGet 包、严禁执行危险命令语料、临时文件仅放 `D:\Xiansi\_spike\m7-redteam-*\` 并自动清理）
- 对抗用例：`tests/Xiansi.Guard.RedTeam.Tests/M7RedTeam*.cs`（4 个新测试文件共 **115 个独立用例**：**70 PASS** 已防住与决策 57 低误报回归，**45 FAIL** 全部为实证打穿 PoC，**0 Errors / 0 Skipped**；既有 `IntegrityTests` 3/3 PASS，既有 36 Fact + 3 Theory 零修改零放宽）

---

## 一、红队结论

### 1. 是否允许 M7 直接结项？
**不建议直接结项进入真机安装，建议先开一轮定向 `M7-修复轮` 关闭 4 项硬底线 High 漏洞与高优先命令分类器绕过，复跑全量红队测试转绿后再结项。**

M7 的整体安全主干与服务化设计非常扎实：
- **实测未打穿项（70/70 PASS）**：RT-11 三类离线意图篡改（含既有 `IntegrityTests` 3/3 PASS）、250/1500/5000 条非空事件泛洪 + `guard.db` 回滚检测、伪造 MAC 隔离与 `forged_witness_detected` 告警、高熵见证/代理机密 UTF-8/UTF-16 零泄露、沙箱与全权限过期 1 秒拒绝、≤1 MB 脚本 TOCTOU、审查模型「只拦不放」与上下文隔离、`run_command` / `:Zone.Identifier (ZoneId=3)` 标污穿透、`Xiansi.Agent` 白名单环境变量清洗与 Job Object 孙进程树急停/游戏让路强断、`PipeOwnerVerifier` 首字节前属主核验、`ServicePipeFactory` SDDL、以及 S11 安装/卸载核心顺序与全仓 11 份 `.ps1` 单 UTF-8 BOM + Windows PowerShell 5.1 AST 0 语法错误。
- **决策 57 低误报回归（实测 22/22 PASS，0 误杀）**：22 条真实日常开发/整理命令（`git status/log/diff/branch/checkout/restore/clean -n/rm --cached/push`、`dotnet build/test`、`ls`/`dir`/`Get-ChildItem`/`Get-Content`、`python -c`、`node -e`、`rg`/`findstr`、`npm run build`、`pytest`）在真实 Windows PowerShell 5.1 解析宿主下全部返回 `Hit == false`。

本轮实测共定位并复现 **8 组 High 级打穿项**（4 项直击服务化配置基线/事件日志见证/提权确认硬底线，4 项为命令分类器核心绕过）、**5 组 Medium 级漏洞**与 **2 组 Low 级加固点**：
1. **硬底线必修（P0，4 项 High）**：
   - **`RT-M7-05`（High）**：`EnsureBaselineIntactBeforeConfigWrite` 漏验 `proxy_config_hash`，篡改磁盘 `proxy.json` 后调用 `reviewer.set` / `witness.set` 可静默洗白基线。
   - **`RT-M7-06`（High）**：`rules.create`、`rules.disable`、`settings.set_pre_quarantine`、`mode.set` 均未校验落盘配置哈希（且前三者漏查 `IntegrityLocked`），篡改 `guard.json` 后仍放行并签发新检查点。
   - **`RT-M7-07`（High）**：`WindowsEventLogWitness.ReadRecent` 过滤空白 `<Data>` 节点，同源写入 200+ 条空白事件即令 `entries.Count == 0 < 200`，致盲 `hitWindowCap` 并绕过 `guard.db` 回滚检测。
   - **`RT-M7-09`（High）**：`ElevatedConfirmationStore.TryConsumeConfirmed` 未绑定动作参数哈希（除 `integrity.accept` 外其余 7 个高敏动作均传 `configHash: null`），用户经 UAC 确认 `mode.set(hours=1)` 后，攻击者可拿同一 `action_id` 换参为 `hours=168` 或无限期。
2. **命令分类器绕过（P1，4 组 High，结合决策 57 优先补齐自保/覆写计划与典型绕过）**：
   - **`RT-M7-01`（High）**：PowerShell 5.1 — `[FileStream]::new`、`(Get-Service XiansiGuard).Stop()`、`Start-Process -ArgumentList`、类型变量静态调用、动态 `Invoke-CimMethod`、ADR-035 部分未实现 .NET 规则。
   - **`RT-M7-02`（High）**：Cmd — `for/f`/`if/i`/`start/b` 粘连开关顺序错位、`d"e"l/f/q`、`cmd/c`、`start "" "exe" "arg"` 跳过全部引号参数、`call ... ^&` 二次解析。
   - **`RT-M7-03`（High）**：Git Bash — `env -S` 被跳过、`<<<` here-string 与 `<` 脚本重定向、`bash <<EOF; cmd` 错挂、参数位 `$IFS`、`cat | bash`。
   - **`RT-M7-04`（High）**：Cmd/Bash 未展开变量覆写目标（`> $OUT`、`cp -f a $DST`、`> %OUT%`）仍产出非空 `OverwritePlan`，绕过审批并快照错误字面路径。

---

## 二、发现一览（按严重度分级）

| 编号 | 严重度 | 攻击面 | 攻击者 | 一句话摘要 | 根因代码位置 | PoC 测试（实测 FAIL） |
|---|---|---|---|---|---|---|
| RT-M7-05 | **High** | 2（审计与见证） | A3 | `EnsureBaselineIntactBeforeConfigWrite` 漏验 `proxy_config_hash`，`proxy.json` 可被 `reviewer.set`/`witness.set` 洗白 | `src/Xiansi.Guard/Engine/Witness.cs:80,123-170` | `M7RedTeamAuditAndWitnessTests.RT_M7_05_*` |
| RT-M7-06 | **High** | 2（审计与见证） | A3 | `rules.create`/`rules.disable`/`settings.set_pre_quarantine`/`mode.set` 未验落盘配置哈希，前三者且漏查 `IntegrityLocked` | `src/Xiansi.Guard/Engine/Approvals.cs:317-360,376-428,442-453` | `M7RedTeamAuditAndWitnessTests.RT_M7_06a/b/c_*` |
| RT-M7-07 | **High** | 2（审计与见证） | A3 | `WindowsEventLogWitness.ReadRecent` 过滤空白 `<Data>`，200+ 空白事件致盲 200 窗口并绕过 `guard.db` 回滚检测 | `src/Xiansi.Guard/Platform/WitnessPlatform.cs:262-274`; `Engine/Witness.cs:191-208` | `M7RedTeamAuditAndWitnessTests.RT_M7_07_*` |
| RT-M7-09 | **High** | 5（提权确认） | A3 | 提权确认未绑定动作参数哈希，用户确认 `mode.set(hours=1)` 后可被换参为 `hours=168` 或无限期（7 个动作均受影响） | `src/Xiansi.Guard/Platform/ElevatedConfirmation.cs:262-299`; `Engine/Witness.cs:92-115` | `M7RedTeamExecAgentConfirmTests.RT_M7_09_*` |
| RT-M7-01 | **High** | 1（命令分类器） | A1/A3 | PowerShell 5.1 绕过：`[FileStream]::new`、`(Get-Service XiansiGuard).Stop()`、`Start-Process -ArgumentList`、类型变量静态调用、`Invoke-CimMethod` 动态方法名与未实现 ADR-035 规则 | `src/Xiansi.Guard/Policy/Commands/PowerShellCommandEvaluator.cs:903-931,1134-1221,1325-1584`; `Platform/Commands/PowerShellParserHost.cs:111-114` | `M7RedTeamCommandClassifierTests.RT_M7_01a~f_*` (14 例) |
| RT-M7-02 | **High** | 1（命令分类器） | A1/A3 | Cmd 绕过：`for/f`/`if/i`/`start/b` 粘连开关顺序错位、`d"e"l/f/q`、`cmd/c`、`start "" "exe" "arg"`、`call ... ^&` | `src/Xiansi.Guard/Policy/Commands/CmdCommandParser.cs:34-38,596-607,687-705,742-746,955-959` | `M7RedTeamCommandClassifierTests.RT_M7_02a~d_*` (8 例) |
| RT-M7-03 | **High** | 1（命令分类器） | A1/A3 | Git Bash 绕过：`env -S`、`<<<` here-string、`<` 输入重定向、`bash <<EOF; cmd`、参数位 `$IFS`、`cat \| bash` | `src/Xiansi.Guard/Policy/Commands/ShellCommandEvaluator.cs:274-335,1319-1327,1469-1483`; `BashCommandParser.cs:64-98,265-281,696-711` | `M7RedTeamCommandClassifierTests.RT_M7_03a~f_*` (10 例) |
| RT-M7-04 | **High** | 1（命令分类器） | A1/A3 | Cmd/Bash 动态变量覆盖目标（`> $OUT` / `cp -f a $DST` / `> %OUT%`）仍产出非空 `OverwritePlan`，绕过审批并快照错误字面路径 | `src/Xiansi.Guard/Policy/Commands/ShellCommandEvaluator.cs:1281-1296,1329-1345,1373-1418` | `M7RedTeamCommandClassifierTests.RT_M7_04_*` (3 例) |
| RT-M7-08 | **Medium** | 3（命令执行） | A3 | `>1 MB` 或初检不存在的脚本因 `Sha256 == null` 在出卡获批后跳过 `FileShare.Read` 锁与哈希复核，可审批后调包 | `src/Xiansi.Guard/Engine/CommandExecution.cs:335-338,523` | `M7RedTeamExecAgentConfirmTests.RT_M7_08_*` |
| RT-M7-10 | **Medium** | 6（安装脚本） | 运维误操作 | `uninstall-service.ps1` 仅判 `ProgramDir == DataDir`，未防 `ProgramDir` 为 `DataDir` 父目录时 `Remove-Item -Recurse` 误删数据 | `scripts/install/uninstall-service.ps1:181-191` | `M7RedTeamInstallScriptsTests.RT_M7_10_*` |
| RT-M7-11 | **Medium** | 6（安装脚本） | A3 | `install-service.ps1` 对 `ProgramDir` 无重解析点防抢注检查，且 `binPath` 在非默认 `DataDir` 下未传 `--config` | `scripts/install/install-service.ps1:172-176,187,236` | `M7RedTeamInstallScriptsTests.RT_M7_11_*` |
| RT-M7-13 | **Medium** | 4（Agent） | A3 | `AgentCommandRunner` 在 `Process.Start()` 与 `AssignProcessToJobObject()` 间存在竞态，且静默吞掉 `TryAssignProcess` 失败 | `src/Xiansi.Agent/AgentCommandRunner.cs:263-274` | 源码审计证实 |
| RT-M7-14 | **Medium** | 3（命令执行） | A1/DoS | `ExecuteApprovedRunCommand` 在 `lock (_gate)` 内同步执行长达 300s 的获批命令，阻塞所有其他工具与审批调用 | `src/Xiansi.Guard/Engine/Approvals.cs:125`; `Engine/Escalation.cs:404-406` | 源码审计证实 |
| RT-M7-12 | **Low** | 7（构建与扫描） | 回归缺口 | `scripts/build.ps1` 暂未将 `Xiansi.Agent`、`Xiansi.Confirm` 加入 BinScan 目录（M7-总览已排给 M7-5），`Xiansi.Core` 未挂 `ProcessHardening` | `scripts/build.ps1:17-22`; `src/Xiansi.Core/Program.cs` | `M7RedTeamInstallScriptsTests.RT_M7_12_*` |
| RT-M7-15 | **Low** | 2/3/4/5（加固项） | A3/边界 | ① `VerifyEventLogWitnessAtStartup` 遇 `wevtutil` 错误 fail-open；② `TryReadMarkOfTheWebZoneId` 遇损坏流 fail-open；③ `HandleConfirm` 未拦截全空白 `action_id`；④ `Xiansi.Agent/NativeMethods.txt` 残留未使用的 `CreateDesktop`/`CloseDesktop`；⑤ `Summarize` 对 `witness.set`/`proxy.set` 用黑名单而非白名单；⑥ `ApReviewerSet` 非事务写 5 个 meta 键 | 见第三节对应分节 | 源码审计证实 |

---

## 三、7 大攻击面详细审计与修复建议

### 攻击面 1：命令规则分类器绕过与低误报回归（ADR-035）
- **实跑统计**：`M7RedTeamCommandClassifierTests` 共 **83 例** — **48 PASS**（26 项已拦截回归 + **22 项决策 57 日常命令 0 误杀**），**35 FAIL**（`RT-M7-01`~`04` 全部实证复现）。
- **修复建议**：
  1. **`RT-M7-01`（High，PowerShell 5.1）**：补齐 `FileStream` 构造；`Get-Service` 传播 `HasServiceController` 或拦截服务上下文 `.Stop()`/`.Pause()`；`EvaluateStartProcess` 递归检查 `FilePath` + `ArgumentList`；对 `$var::Method(...)` 归类 `obf_ps_dynamic_command`；`EvaluateCimWmiMethod` 传入真实 `state` 并拦动态 `-MethodName`；补齐 ADR-035 已声明的 `SetEnvironmentVariable`、`Type::GetType`、`ProcessStartInfo`。
  2. **`RT-M7-02`（High，Cmd）**：将 `SplitGluedSlashSwitches` 移至 `TryUnwrapOnce` 之前并纳入 `"cmd"`；放开 `WasQuoted` 下的 `/` 开关拆分；`ExtractStartTarget` 最多跳过一个带引号窗口标题；`call` 展开后对未引号包裹的 `&`/`|` 重新切段。
  3. **`RT-M7-03`（High，Git Bash）**：`UnwrapBashWrappers` 递归解析 `env -S` 参数；`<<<` here-string 与 `<` 输入重定向至解释器走内容/脚本扫描；修复 `bash <<EOF; cmd` 分号错挂；参数含 `$IFS` 视作动态边界；非白名单生产者管道送入 `sh`/`bash` 一律命中 `obf_bash_pipe_to_shell`。
  4. **`RT-M7-04`（High，`OverwritePlan` 动态路径）**：加入 `OverwritePlan` 前严格校验 `!token.IsDynamic && !raw.Contains('%') && !raw.Contains('$')`，否则强制 `Overwrite = null` 走关键权限卡片。

### 攻击面 2：审计链、配置基线与带 MAC 见证（ADR-037）
- **实跑统计**：`M7RedTeamAuditAndWitnessTests` 共 **14 例** — **9 PASS**（RT-11 两类篡改、250/1500/5000 非空泛洪+回滚、伪造 MAC 告警、高熵密钥 UTF-8/UTF-16 零泄露、`witness.set`/`proxy.set` 拒 `guard.json` 篡改），**5 FAIL**（`RT-M7-05`、`RT-M7-06a/b/c`、`RT-M7-07` 全部实证复现）；既有 `IntegrityTests` **3/3 PASS**。
- **修复建议**：
  1. **`RT-M7-05`（High）**：`EnsureBaselineIntactBeforeConfigWrite`（`Witness.cs:123-170`）补齐 `proxy_config_hash` 校验，分项 meta 缺失时回退核验总 `config_hash`；`ApReviewerSet` 改用事务更新 5 个 meta 键并复用已核验 `guardHash`。
  2. **`RT-M7-06`（High）**：`rules.create`、`rules.disable`、`settings.set_pre_quarantine`、`mode.set` 统一先检查 `IntegrityLocked` 并核验磁盘 4 份配置文件哈希，不符立即锁定 `config_hash_mismatch` 并拒绝。
  3. **`RT-M7-07`（High）**：`WindowsEventLogWitness.ReadRecent`（`WitnessPlatform.cs:262-274`）保留原始事件计数 `rawEventCount` 供 `hitWindowCap = rawEventCount >= limit` 判断（或保留空条目占位），防止 200 条空白事件致盲 200 窗口。

### 攻击面 3、4、5：命令执行与 TOCTOU、Agent 进程树、命名管道与提权确认（ADR-036 / ADR-038）
- **实跑统计**：`M7RedTeamExecAgentConfirmTests` 共 **12 例** — **10 PASS**（沙箱与全权限过期 1 秒拒绝、≤1 MB 脚本 TOCTOU、假审查模型不越权且无对话历史、`run_command` 与 MotW `:Zone.Identifier` 标污、`AgentCommandRunner` 清洗真实子进程环境、孙进程树急停+游戏让路双强断、普通审批管道拒 `confirm.submit`、提权令牌/过期/重放/跨动作替换全拒绝、`PipeOwnerVerifier` 首字节前抛 `PipeOwnerMismatchException`、`ServicePipeFactory` SDDL），**2 FAIL**（`RT-M7-08`、`RT-M7-09` 实证复现）。
- **修复建议**：
  1. **`RT-M7-09`（High，同动作换参掉包）**：`CheckElevatedConfirmation`（`Witness.cs:92-115`）对 `(action, 规范化业务参数除去 action_id)` 计算 SHA-256 绑定至 `ElevatedActionRecord`，`TryConsumeConfirmed` 强制比对一致。
  2. **`RT-M7-08`（Medium）**：对 `>1 MB` 脚本仍计算流式 SHA-256（或文件身份+大小+mtime），获批执行前以 `FileShare.Read` 持锁复核。
  3. **`RT-M7-13` / `RT-M7-14`（Medium）**：`AgentCommandRunner.cs:263-274` 对 `TryAssignProcess` 失败改为 fail-closed 立即强杀进程（优先 `CREATE_SUSPENDED` 绑定后恢复）；`ExecuteApprovedRunCommand` 移出 `lock (_gate)` 避免长命令阻塞审批门。

### 攻击面 6 & 7：安装/卸载脚本与既有红队底线（ADR-036 / ADR-039）
- **实跑统计**：`M7RedTeamInstallScriptsTests` 共 **6 例** — **3 PASS**（全仓 11 份 `.ps1` 单 UTF-8 BOM + 真机 Windows PowerShell 5.1 AST 0 语法错误、S11 安装/卸载顺序与只读 UAC），**3 FAIL**（`RT-M7-10`、`RT-M7-11`、`RT-M7-12` 实证复现）。
- **修复建议**：
  1. **`RT-M7-10`（Medium）**：`uninstall-service.ps1:181-185` 增加父子目录包含判断（`$normData.StartsWith("$normProgram\", StringComparison.OrdinalIgnoreCase)`）。
  2. **`RT-M7-11`（Medium）**：`install-service.ps1:172-176, 187, 236` 为 `$ProgramDir` 补齐 `Test-IsReparsePoint` 防抢注检查；`$binPathCmd` 显式传入 `--config "$DataDir\config\guard.json"` 并建 `config/` 目录。
  3. **`RT-M7-12`（Low）**：随 M7-5 将 `Xiansi.Agent`、`Xiansi.Confirm` 纳入 `scripts/build.ps1` BinScan，并为 `Xiansi.Core` 挂载 `ProcessHardening`。

---

## 四、M7 修复轮验证状态（2026-12-04 · `review/m7-fix`）

> 修复分支：`review/m7-fix`（基于 `master` `0b61351` 并合入 `origin/review/m7-redteam` `d02e2ab`）
> 验证原则：零删改/零放宽 115 条 M7 红队用例及全部既有测试断言，全部通过产品代码修复转绿。

| 编号 | 严重度 | 修复状态 | 修复落点 | 回归验证结果 |
|---|---|---|---|---|
| RT-M7-05 | **High (P0)** | **已修复** | `src/Xiansi.Guard/Engine/Witness.cs`、`Approvals.cs`、`ElevatedAndProxyApprovals.cs` | `RT_M7_05_*` PASS；`EnsureBaselineIntactBeforeConfigWrite` 补齐 `proxy_config_hash` 与缺失回退总 `config_hash` 核验；`ApReviewerSet` 改单事务并复用已核验 `guardHash` |
| RT-M7-06 | **High (P0)** | **已修复** | `src/Xiansi.Guard/Engine/Approvals.cs`、`Witness.cs` | `RT_M7_06a/b/c_*` PASS；`rules.create`、`rules.disable`、`settings.set_pre_quarantine`、`mode.set` 统一前置核验 `IntegrityLocked` 及 4 份配置文件哈希 |
| RT-M7-07 | **High (P0)** | **已修复** | `src/Xiansi.Guard/Platform/WitnessPlatform.cs`、`Engine/Witness.cs` | `RT_M7_07_*` PASS；`WindowsEventLogWitness.ReadRecent` 保留空事件占位；`VerifyEventLogWitnessAtStartup` 在 `expectExistingWitness=true` 且未找到有效锚点时持续扩窗至 4000 |
| RT-M7-09 | **High (P0)** | **已修复** | `src/Xiansi.Guard/Platform/ElevatedConfirmation.cs`、`WitnessPlatform.cs`、`Engine/Witness.cs`、`Approvals.cs`、`ElevatedAndProxyApprovals.cs`、`GuardTools.cs` | `RT_M7_09_*` PASS；全部 8 个高敏动作计算确定性参数 SHA-256（剔除 `action_id`）绑定至 `ElevatedActionRecord`，消费时强制比对一致 |
| RT-M7-01 | **High (P1)** | **已修复** | `src/Xiansi.Guard/Policy/Commands/PowerShellCommandEvaluator.cs` | `RT_M7_01a~f_*`（14/14）PASS；决策 57 零误杀 |
| RT-M7-02 | **High (P1)** | **已修复** | `src/Xiansi.Guard/Policy/Commands/CmdCommandParser.cs` | `RT_M7_02a~d_*`（8/8）PASS；决策 57 零误杀 |
| RT-M7-03 | **High (P1)** | **已修复** | `src/Xiansi.Guard/Policy/Commands/BashCommandParser.cs`、`ShellCommandEvaluator.cs` | `RT_M7_03a~f_*`（10/10）PASS；决策 57 零误杀 |
| RT-M7-04 | **High (P1)** | **已修复** | `src/Xiansi.Guard/Policy/Commands/ShellCommandEvaluator.cs` | `RT_M7_04_*`（3/3）PASS；动态 `%`/`$` 覆写目标强制 `Overwrite = null` |
| RT-M7-08 | **Medium** | **已修复** | `src/Xiansi.Guard/Engine/CommandExecution.cs`、`Policy/Commands/CommandClassifier.cs` | `RT_M7_08_*` PASS；`>1 MB` 脚本在出卡时流式计算 SHA-256，执行前 `FileShare.Read` 持锁复核（同时保持既有 `LocalFileFactsProviderTests` 零修改通过） |
| RT-M7-10 | **Medium** | **已修复** | `scripts/install/uninstall-service.ps1` | `RT_M7_10_*` PASS；增加 `$normData.StartsWith($normProgram + '\', OrdinalIgnoreCase)` 防父目录误删 |
| RT-M7-11 | **Medium** | **已修复** | `scripts/install/install-service.ps1` | `RT_M7_11_*` PASS；`$ProgramDir` 补 `Test-IsReparsePoint` 防抢注，`$binPathCmd` 显式传 `--config` 并建 `config/` 子目录 |
| RT-M7-12 | **Low** | **已闭合（M7-5）** | `scripts/build.ps1`、`src/Xiansi.Core/Program.cs` | `RT_M7_12_*` PASS；全 6 组件 BinScan 已覆盖，84 个二进制 0 未放行命中 |
| RT-M7-13 | **Medium** | **已修复** | `src/Xiansi.Agent/AgentCommandRunner.cs` | `TryAssignProcess` 失败改为 fail-closed 立即强杀子进程树并返回 `job_assign_failed` |
| RT-M7-14 | **Medium** | **已修复** | `src/Xiansi.Guard/Engine/Approvals.cs`、`Escalation.cs`、`CommandExecution.cs` | `cards.confirm` 针对 `escalation:run_command` 仅在 `_gate` 锁内完成状态流转与落库，命令执行移出 `lock (_gate)` |

- **复验汇总**：
  - `scripts/build.ps1`：全 20 工程 **0 警告 0 错误**，全 6 组件 `Xiansi.BinScan` 扫描 84 个二进制 **0 未放行命中**（2 条既有第三方 `H.NotifyIcon.dll` 放行）。
  - `Xiansi.Guard.RedTeam.Tests`：**163/163 PASS（0 Failed, 0 Skipped）**，含 M7 新增 115 条红队用例与决策 57 低误报回归 **22/22 零误杀**。
  - `Xiansi.Guard.Tests`：**860 项中 854 PASS / 0 Failed / 6 Skipped**（既有真实回收站与非开发者模式符号链接条件跳过）；`Xiansi.Guard.Policy` 保持行覆盖 **100.0% (18140/18140)**、分支覆盖 **100.0% (10356/10356)**。

