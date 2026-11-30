# ADR-010 Guard 两条管道的握手、帧格式与对端登记

- 状态：建议（待总负责评审）
- 日期：2026-12-01
- 对应：总方案 v0.9 第 3、4 节；ADR-004；M1 简报第 2 项
- 代码：`src/Xiansi.Guard/Channels/`、`src/Xiansi.Guard/Program.cs`

## 背景
ADR-004 定了「MCP 命名管道 + 审批专用命名管道，校验对端 PID，令牌只在内存里」，但没有定具体协议。M2 的 Supervisor 和 Shell、M3 的大脑都要按这里实现客户端。

## 决定

### 1. 对端登记：经标准输入引导
- Guard 由 Supervisor 拉起，`Xiansi.Guard run --data … --config … --mcp-pipe … --approval-pipe …`。
- 标准输入第一行（继承的匿名管道，别的进程写不进去）：
  `{"brain_pid":…,"shell_pid":…,"mcp_token":"…","approval_token":"…"}`
- Guard 登记时**打开并一直持有**这两个进程的句柄，记下创建时间。持有句柄期间 PID 不会被系统复用；再比创建时间，防「原进程退出、别的进程拿到同一个 PID」。
- 标准输入关闭（Supervisor 消失）时 Guard 退出。
- M1 只支持启动时登记一次。大脑或 Shell 重启后需要重新登记——这需要一条 Supervisor→Guard 的控制通道，**留给 M2 设计**（见交接「需要总负责决定的事项」）。

### 2. 管道
- 名字：默认 `xiansi.guard.mcp`、`xiansi.guard.approval`，可配置。
- ACL：只允许当前用户（读写、建新实例），显式拒绝 NETWORK；关闭继承。没有 `ALL APPLICATION PACKAGES` 和任何 AppContainer SID，所以 MXC 容器里的进程打不开（已实测）。
- 第一个实例带 `FILE_FLAG_FIRST_PIPE_INSTANCE`：名字已被别的进程占用就启动失败，防冒充 Guard。

### 3. 接受连接的顺序（任何一步不过就断开，并写审计）
1. `GetNamedPipeClientProcessId` → 与登记的 PID、创建时间比对；
2. 同一会话、不是 AppContainer、完整性不低于 Medium、同一用户；
3. 读握手行：`XIANSI/1 <令牌>\n`（最长 256 字节，5 秒超时，逐字节读，不多读后面的协议数据），定长时间比较令牌。

令牌只是第二道；单靠偷到的令牌进不来（已实测：同用户其他进程带着正确令牌连两条管道，都被拒）。

### 4. MCP 管道
- 握手之后就是标准 MCP（换行分隔的 JSON-RPC，`ModelContextProtocol` 2.4.0 的 `StreamServerTransport`）。
- 服务端只声明 `tools` 能力。工具由 Guard 显式登记（`GuardTools.All`），schema 由 Guard 自己给出（`additionalProperties: false`），不靠 SDK 反射生成；执行前 Guard 再做一遍严格校验。
- **入站限长**：单条消息超过 3 MB 断开。
- **出站过滤**：Guard 不会主动发 `sampling/createMessage`、`elicitation/create`、`roots/list`；出站流逐条检查，出现就断开（关闭这两项能力的第二道保险）。
- 工具结果是一段 JSON 文本：`{"ok":true,…}` 或 `{"ok":false,"code":"…","message":"…"}`，`IsError` 与 `ok` 一致。

### 5. 审批管道
- 握手之后是帧：4 字节小端长度 + UTF-8 JSON，单帧不超过 1 MB。
- 请求：`{"id":数字,"method":字符串,"params":对象}`，**不允许其他字段**；格式不对直接断开。
- 响应：`{"id":同上,"result":{"ok":…}}`。
- 方法清单见 `GuardEngine.ApprovalMethods`（卡片、批次、票据、自动规则、模式、紧急停止、熔断复位、预隔离开关、完整性、决定记录、告警、维护）。这些方法在 MCP 管道上不存在。

## 后果
- Shell（M2）用 C# 直接实现这个帧格式；React 只经 WebView2 消息和 Shell 说话，拿不到令牌。
- 大脑（M3）用官方 MCP C# SDK 的 `StreamClientTransport`，连接后先写握手行。客户端还应该用 `GetNamedPipeServerProcessId` 确认对面是 Supervisor 拉起的那个 Guard（M1 没做，客户端不在本阶段范围）。
