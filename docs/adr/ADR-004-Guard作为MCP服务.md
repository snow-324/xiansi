# ADR-004 Guard 作为 MCP 服务、Core 作为客户端；审批走独立通道

- 状态：建议（待总负责评审）——**含一项偏离总方案的建议**
- 日期：2026-11-30
- 对应：总方案 v0.6 第 3.2、4.1、4.2、11 节；M0 简报第 4 项
- spike：`spikes/04-guard-mcp/`（`Spike.Guard`、`Spike.Core`、`Spike.ShellSim`）
- 原始输出：`spikes/04-guard-mcp/results/`（`guard.log`、`core.log`、`shell.log`）

## 背景
总方案要求：Guard 以 MCP 服务对「大脑」提供工具，审批能力永不经 MCP 暴露，审批 API 只对界面开放。

## 验证方法
- `ModelContextProtocol` 2.4.0（官方 C# SDK）。
- **MCP 通道**：命名管道 `\\.\pipe\xiansi-m0-guard-mcp`。ACL 只允许当前用户，并显式拒绝 NETWORK 登录。每个连接创建一个 `McpServer`（`StreamServerTransport`）。用 `GetNamedPipeClientProcessId` 记录连接方的 PID 和映像。
- 工具：`list_dir(path)` 和 `request_delete_file(path, reason)`，都是空实现。后者立即返回 `{ticket_id, status:"pending_confirmation", original_path}`。
- **审批通道**：Kestrel 监听 `127.0.0.1:47821`，要求请求头 `X-Xiansi-Token`（32 字节随机数）。另外用 `GetExtendedTcpTable` 按连接端口反查**发起连接的进程**，映像路径必须等于 Shell。
- Core 的越权尝试：
  - 调用 `confirm_delete`、`approve`、`empty_recycle_bin`、`delete_file`；
  - 直接发送 JSON-RPC 方法 `approval/confirm`、`cards/confirm`、`admin/shutdown`；
  - 不带令牌访问审批 API；
  - **带着偷到的真令牌**访问审批 API。

## 实测结果（Core 12/12 通过，Shell 通过）
| 项 | 结果 |
|---|---|
| 协商的 MCP 协议版本 | `2026-07-28` |
| `tools/list` | 只有 `list_dir`、`request_delete_file`，schema 由 SDK 从委托参数自动生成 |
| 正常调用 | 两个工具都正常；`request_delete_file` 立即返回待确认卡片 |
| 调用未注册的工具 | 服务端回 `Unknown tool: '…'`（4/4） |
| 自定义 JSON-RPC 方法 | 服务端回 `Method '…' is not available.`（3/3） |
| 审批 API 不带令牌 | 401 |
| 审批 API 带偷来的令牌、但发起方不是 Shell | **403**（Guard 审计记录：`pid=… image=Spike.Core.exe tokenOk=True callerOk=False`） |
| Shell 查卡片、确认卡片 | 200；卡片状态变为 `confirmed_by_user` |
| Guard 审计 | 每次 MCP 连接、工具调用、审批请求都记录了发起方 PID 和映像 |

## 结论
**可行**。「能力决定边界」这一点在协议层成立：没注册的工具和方法，服务端一律拒绝，客户端无法绕过。单靠令牌不够，**加上连接方进程校验**后，令牌泄露也拿不到审批能力。

## 对总方案的修改建议
1. **偏离第 3.2 节（建议改）**：审批 API 不再用「127.0.0.1 HTTP + 令牌」，改为 **WebView2 消息 → Shell（C#）→ Guard 的审批专用命名管道**。理由：
   - 界面是 WebView2 里的 React。如果它直接发 HTTP，发起连接的进程是 `msedgewebview2.exe`，不是 Shell，按进程校验就失效，只剩令牌这一道（令牌还要交给网页 JS，更容易泄露）；
   - 改走 `postMessage`，React 拿不到令牌，Guard 只需校验管道对端是 Shell 的 PID（Supervisor 拉起 Shell 时把 PID 告诉 Guard）；
   - 不监听任何 TCP 端口，攻击面更小，也不会触发防火墙（见 ADR-002 的事故）。
   - 如果仍需 SignalR 推送，可由 Shell 转发 WebMessage。
2. **MCP 通道用命名管道**：ACL 只允许当前用户、拒绝网络登录。Guard 用 `GetNamedPipeClientProcessId` 校验对端是 Supervisor 拉起的 Core PID，不是就断开。将来换大脑时，只需把新大脑的 PID 登记给 Guard。
3. **M1 补对抗测试**：
   - 从 MXC 容器里连这两条管道，期望被拒（ACL 里没有 AppContainer SID，预期会拒，本次没测）；
   - 同用户的其他进程连 MCP 管道，期望因 PID 不符被断开；
   - 恶意的 `tools/call` 参数（超长、非法 schema）。
4. SDK 锁定 `ModelContextProtocol` 2.4.0。工具 schema 由 SDK 从委托生成，Guard 仍要在执行流水线第 1 步自己做严格的 schema 校验，不能依赖 SDK。
