# ADR-023 Core 骨架：闹钟、认知周期、唤醒与游戏让路、活动模式

- 状态：建议（待总负责评审）
- 日期：2026-12-02
- 对应：总方案 v0.9.2 第 6 节；M2 简报第 5、6 项；ADR-007
- 代码：`src/Xiansi.Core/`（`Alarms/`、`Cycles/`、`Modes/`、`Wake/CoreRuntime.cs`）、`src/Xiansi.Common/Games/`

## 决定

### 1. 闹钟
- 存在 `core.db`（WAL + `synchronous=FULL`），重启不丢。字段含原始时长 `duration_s`。
- 范围 10 分钟到 24 小时（含两端），**必须附理由**（≤500 字符）。**超出范围、理由缺失或过长一律拒绝**（`TooShort` / `TooLong` / `ReasonMissing` / `ReasonTooLong`），不截断、不落库。
- 仅测试：Core 命令行 `--test-short-alarm <秒>` 把最短间隔改小，最长不变；默认策略不受影响。正式运行不得使用（Supervisor 的 `--core-arg` 才能传，大脑不能碰）。
- **时钟回拨**：到期时间钳制为「现在 + 原时长」（`ClampToDurations`），每次触发和每次启动都做；启动时与持久化的 `last_seen_utc` 比较，发现回拨在日志里写出幅度。时钟向前跳不处理（闹钟只会提前到期，不会丢）。
- **恢复闹钟**：周期在「定闹钟」之前被打断（崩溃、被强杀）时，唤醒它的闹钟已被用掉，Core 重启后会一直睡下去。所以每次启动、以及从暂停手动恢复时，**如果没有任何待触发的闹钟，补一个最短间隔的「recovery」闹钟**（理由写明）。暂停期间不补。
- 重启时已经过期的闹钟：合并成**一次**唤醒。

### 2. 唤醒来源与睡眠
- 来源只有：用户指令、闹钟、开机或从睡眠恢复（`WakeSource` 四个值：开机与恢复各一，都属「自主」）。不作为唤醒条件：磁盘、内存、目录变化、心跳、他人消息。
- **睡着时只有一个计时器**（`TimeProvider.CreateTimer`，目标 = 下一个闹钟与下一次游戏复查中较早者）；没有轮询（测试：睡 2 小时期间游戏检查次数为 0；没有闹钟没有复查时计时器数为 0）。
- 开机唤醒只在 Supervisor 登录后第一次拉起 Core 时（`--start-reason boot`）做一次；崩溃重启和退出安全模式后的拉起都是 `restart`，不触发。
- 从睡眠恢复：`PowerRegisterSuspendResumeNotification`（回调方式，不需要窗口和消息循环）。

### 3. 认知周期状态机
`WAKE → SNAPSHOT → RECALL → DECIDE → ACT → REFLECT → COMMIT → 定闹钟 → SLEEP`。每走一步写 `cycle_log`；`cycles.status`：running / completed / interrupted / paused_game / aborted。
- 单周期上限：**20 次工具调用、15 分钟**，在每次工具调用的边界检查；达到后不再调用工具，REFLECT / COMMIT / 定闹钟照常走完（上限只截断这个周期，`note=tool_call_limit|time_limit`）。第 21 次调用不会发生。
- 启动时把仍是 running 的周期标为 `interrupted`；`paused_game`（存档着的）保留。
- DECIDE 本阶段用替身（`StubDecider`）：调用 N 次 `guard_status` + 定下一个闹钟。工具调用走真实的 MCP 客户端连 Guard，**只用 `guard_status` 验证连通**。M3 换成真正的大脑（`IDecider`）。
- 每个周期记录范围 `scope`（full / steward / respond），供 M3 受限。

### 4. 游戏让路
- 判定逻辑在共享库 `Xiansi.Common.Games`，**Core 与 Guard 共用同一套**：独占全屏或 D3D 全屏（`SHQueryUserNotificationState` 为 BUSY / D3D 全屏 / 演示模式）、前台是覆盖整屏的无边框窗口、命中游戏清单（Steam / Epic 游戏库目录、Minecraft、手动添加的程序）、GPU 占用（可选，默认关）。**排除清单**默认含 Wallpaper Engine、steamwebhelper、SteamVR；排除清单里的进程既不算清单命中，也不算「前台全屏」。结果 `GameVerdict` 写明命中的信号和进程；周期的 SNAPSHOT 与 `core_status` 里都带着它。
- 游戏库 exe 名在检测器创建时索引一次，之后每次只比对进程名，名字命中才取完整路径（ADR-007 的优化）。
- Guard 一侧：`RealGameProbe` 接到 `IGameActivityProbe`，缓存 3 秒；流水线第 7 步对非 `guard_status` 的调用返回 `user_gaming`（M1 已有逻辑，本阶段只接上真实实现）。
- **醒来时在打游戏**：推迟唤醒，每 15 分钟复查一次（待处理的来源保留、合并成一次；复查前不会因别的事件重新判断）。**打游戏期间零自主周期**（测试：8 小时模拟，32 次复查，0 个周期、0 次工具调用）。
- **周期进行中开始打游戏**：在**下一个工具调用的边界**存档（`checkpoint`：决定、下一个工具序号、已调用次数、已用时间）并停下，调用 `IActiveWorkReleaser`（M5/M6 之前是空实现）；之后每 15 分钟复查，游戏结束后从存档继续；让路的时间不计入 15 分钟预算。存档在 `core.db`，Core 重启后仍可继续。
- **打游戏时来的用户指令**：照样执行，但标成「只做轻量回复」（`light_only`）：不调用工具、不受游戏边界检查影响；具体怎么回复留给 M3。
- 真实判定的实机验证：本机 Steam 库索引 61 个 exe，当前无误报（Wallpaper Engine 在排除清单里）。**真实游戏全屏下的判定仍待用户配合**（`scripts/gametest-m2.ps1`）。

### 5. 活动模式（持久化在 `core.db`）
| 模式 | 闹钟 | 开机 / 恢复 | 用户指令 |
|---|---|---|---|
| 全自主（默认） | ✓ | ✓ | ✓ |
| 仅管家 | ✓（周期 scope=steward） | ✓ | ✓ |
| 仅响应 | ✗ | ✗ | ✓ |
| 暂停 | ✗ | ✗ | ✗（拒绝，等手动恢复） |

被模式挡掉的闹钟**不丢**：保留在库里，不设计时器；切回允许的模式时过期的闹钟立刻触发一次。「暂停」连用户指令都拒绝，是本 ADR 的解释（总方案只说「等你手动恢复」）；M4 如需「暂停时仍可对话」再改。

### 6. 并发模型
所有唤醒与状态变化经一个串行 pump，**一次只跑一个周期**；周期运行时到达的用户指令排队，运行完依次执行；自主唤醒在周期运行时被合并。
