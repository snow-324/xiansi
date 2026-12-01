# ADR-020 Supervisor 进程模型：启动顺序、Job 策略、stdio 通道、Shell 反向监视

- 状态：建议（待总负责评审）
- 日期：2026-12-02
- 对应：总方案 v0.9.2 第 4、6.4、11、17 节；M2 简报第 2 项；ADR-001（Job 策略二选一）、ADR-010
- 代码：`src/Xiansi.Supervisor/`（`Orchestrator.cs`、`Children/Children.cs`、`Restart/RestartPolicy.cs`）、`src/Xiansi.Common/Protocol/Wire.cs`

## 背景
ADR-001 留下一个待定项：Supervisor 的 Job Object 策略二选一——（推荐）`KILL_ON_JOB_CLOSE` + 由 Shell 反向监视；或不用 Job、改为子进程监视父进程。M2 要把它定下来，并定出 Supervisor 与 Core、Shell 之间怎么说话。

## 决定

### 1. 启动顺序
1. 先拉起 Core 和 Shell（拿到它们的 PID）；
2. 再拉起 Guard，经 Guard 的标准输入按 ADR-010 交出 `{"brain_pid":Core,"shell_pid":Shell,"mcp_token","approval_token"}`；Guard 打印 `guard ready`；
3. 然后把 **Guard 的 PID 和各自的令牌** 经 Core、Shell 的标准输入交给它们（`guard_ready` 消息），它们据此连管道并核对管道对端（ADR-022）。

令牌是 Supervisor 用 32 字节随机数生成的 64 位十六进制串，**只经继承的匿名管道（标准输入）传递**：不在命令行里、不进环境变量、不写文件、不进日志（测试逐项检查）。Core 只拿到 MCP 令牌，Shell 只拿到审批令牌。

### 2. Job 策略：采用推荐方案
- Guard 和 Core 放进同一个 Job，设 `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`。Supervisor 无论怎么消失（崩溃、被强杀），它们都随之结束，没有孤儿（混沌测试里强杀 Supervisor 后实测）。
- **Shell 不在 Job 里**，由它监视 Supervisor。理由：只有这样，Supervisor 消失之后才还有一个活着的东西能把它拉起来。
- 已知的小缺口：进程创建与加入 Job 之间有一个很短的窗口（.NET 的 `Process.Start` 不支持 `CREATE_SUSPENDED`），这期间子进程自己再起的孙进程不在 Job 里。Guard 和 Core 在启动后才会再起子进程（M6 的浏览器、容器由 Guard 自己用 Job 托管），所以本阶段无影响；M6 要再看一次。

### 3. Shell 反向监视：「重新拉起 Supervisor，然后让位」
- Shell 的标准输入是 Supervisor 持有写端的匿名管道。**标准输入读到 EOF 且没有收到 `shutdown` = Supervisor 消失了**（只有 Supervisor 持有写端，子进程不继承它）。
- Shell 用 `hello` 消息里给的命令行（Supervisor 自己的 exe 和参数，`--start-reason` 换成 `recover`）重新拉起 Supervisor，**然后自己退出**。新的 Supervisor 会拉起新的 Shell。
- 不做「新 Supervisor 接管仍在运行的 Shell」：已运行的进程没法拿到一条新的继承管道。代价是托盘图标闪一下。
- Supervisor 单实例：每个登录会话一个（`Local\Xiansi.Supervisor.<数据根哈希>` 互斥体；被 Shell 重新拉起时旧实例可能还在退出，新实例最多等 8 秒；被强杀的持有者留下的 abandoned 互斥体视为可获取）。
- Supervisor 自己的崩溃循环：状态文件 `supervisor\state.json` 记录启动时间，窗口内启动次数达到上限也进入安全模式（同样的 10 分钟 5 次）。
- 已知缺口：Shell 和 Supervisor **同时**被杀，没人能把 Supervisor 拉起来，要等下次登录（HKCU Run）。

### 4. 线路协议（Supervisor ↔ Core、Shell）
- 每行一个 JSON 对象，字段 `t` 是类型；单行上限 64 KB（`BoundedLineReader`，超长整行丢弃，不会耗尽内存）；UTF-8 无 BOM。
- Supervisor → 子进程（子进程的标准输入）：`hello`（仅 Shell：Supervisor PID、重启命令行、是否安全模式）、`guard_ready`（Guard PID、管道名、令牌）、`guard_down`、`status`（安全模式）、`notice`（托盘提示文字）、`user_command`、`emergency_stop`、`resume`、`set_mode`、`shutdown`。
- 子进程 → Supervisor（标准输出）：Core 的 `core_status`（睡觉、醒着、让路、暂停 + 命中的游戏进程 + 下次醒来时间）；Shell 的 `emergency_stop`、`user_command`、`resume`、`leave_safe_mode`、`quit`。Supervisor 把 `core_status` 原样转给 Shell，并在 Shell 重启后补发最近一条。
- 用户指令本阶段由 Shell 经 Supervisor 转发给 Core（界面在 M4）；Core 不在时（安全模式、重启中）Shell 收到一条 `notice`，指令不会无声消失。

### 5. 崩溃恢复
- 每个进程独立的指数退避：0.5 s → 1 s → 2 s …（上限 30 s）；稳定运行超过 2 分钟后再崩溃，退避从头算。
- Core 崩溃：先向 Guard `unregister brain`（旧令牌立即作废），退避后重启，生成新令牌，经控制通道 `register brain`（ADR-021），收到确认后才把 `guard_ready` 交给新 Core。Shell 同理。
- Guard 崩溃：通知 Core、Shell `guard_down`；退避后重启 Guard（用当前 Core/Shell 的 PID、**全新**令牌引导），再给 Core、Shell 新的 `guard_ready`。Core、Shell 不重启。Guard 起不来（例如管道名被冒充者占着，`FirstPipeInstance` 失败）就一直崩溃循环，进入安全模式。
- **安全模式**：10 分钟内 Guard + Core 崩溃合计 5 次进入。只开 Shell（Core 被结束，不再拉起），Shell 的托盘变灰并弹提示；**Guard 仍然受监护**（Shell 要靠它收紧急停止的确认，卡片也还在）；Shell 自己的崩溃只退避重启、不计入（「只开 Shell」对 Shell 崩溃循环没有意义）。状态写进 `state.json`，Supervisor 被拉起后仍保持；新的登录会话（`--start-reason boot`）重新尝试正常启动。用户在托盘点「退出安全模式」才离开，崩溃计数清零。
- **进程优先级**：Core 在启动后立刻被设为 BELOW_NORMAL + EcoQoS（Supervisor 一侧用句柄设置并读回；Core 启动时自己也再设一次并在日志里写出读回的结果）。

## 后果
- Core 不在 Job 之外，Guard 的生命期不超过 Supervisor；这是有意的。
- 总方案 4 节的描述「Shell（不在 Job 内，负责在 Supervisor 消失时把它拉起）」落实为「拉起后让位」。
- 配套测试：`tests/Xiansi.Supervisor.Tests`（编排器单元测试用假进程；`EndToEndTests` 用真实的 exe）。
