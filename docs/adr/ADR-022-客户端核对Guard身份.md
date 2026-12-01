# ADR-022 客户端核对 Guard 的身份（管道服务端 PID）

- 状态：建议（待总负责评审）
- 日期：2026-12-02
- 对应：总方案 v0.9.2 第 21 节第 34 条；M2 简报第 4 项；`docs/security/threat-model-M1.md` 第 6 节第 2 条；ADR-010 第 3 节「后果」
- 代码：`src/Xiansi.Common/Pipes/PipeServerVerifier.cs`、`ApprovalPipeClient.cs`；`src/Xiansi.Core/Mcp/GuardMcpClient.cs`；`src/Xiansi.Shell/Host/ShellHost.cs`

## 背景
Guard 一侧会核对连进来的客户端（PID、创建时间、会话、完整性、用户、令牌）。反过来没有：同用户的进程可以抢先或额外建一个同名管道实例（ACL 允许当前用户建新实例），冒充 Guard，骗客户端把令牌写给它，或者回给客户端假的审批结果。

## 决定
- Core 连 MCP 管道、Shell 连审批管道，都走同一个入口 `PipeServerVerifier.ConnectVerifiedAsync(pipe, expectedGuardPid)`：连接后立刻用 `GetNamedPipeServerProcessId` 取服务端 PID，与 Supervisor 在 `guard_ready` 里给出的 Guard PID 比对。
- **在写出握手行（令牌）之前核对**。对不上：断开、抛 `PipeImpostorException`、写告警（Core：日志 `SECURITY`；Shell：托盘提示「审批管道的对端不是 Guard，已拒绝连接」，`ShellView.SecurityAlert` 置位）。令牌不会交给冒充者。
- 期望的 Guard PID 来自 Supervisor（它自己拉起的 Guard），经标准输入送达；Guard 重启后 Supervisor 发新的 PID，旧的作废（`guard_down` / `guard_ready`）。
- 连接被冒充者的实例接走时不重试写任何东西；Core 的调用返回 `guard_impostor`，周期里该工具调用记为失败，周期照常走完。

## 已知局限
- 这只防「实例冒充」。如果冒充者抢在 Guard 之前建了第一个实例，Guard 自己会因 `FirstPipeInstance` 起不来（Supervisor 看到崩溃循环 → 安全模式），而不是客户端连错对象。
- 核对发生在连接建立之后、第一个字节之前；`GetNamedPipeServerProcessId` 返回的是创建该管道实例的进程，不是之后可能通过句柄继承拿到它的进程。同用户进程句柄复制类的攻击不在本 ADR 范围（见 ADR-021 残余风险）。

## 测试
- `PipeServerVerifierTests`（真实的另一个进程做冒充者，断言它收到 0 字节）；`GuardMcpClientTests`（真实 Guard 通过；PID 错误被拒；冒充者收不到令牌；Guard 消失后软失败）；`ShellApprovalTests.An_impostor_pipe_is_refused_alerted_and_never_receives_the_token`。
