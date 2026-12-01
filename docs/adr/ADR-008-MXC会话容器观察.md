# ADR-008 MXC 会话容器（isolation_session）：只探测，作为观察项

- 状态：观察项（待总负责评审）
- 日期：2026-11-30
- 对应：总方案 v0.6 第 10 节「观察项」；调研 01 的 A.1、A.5 节；M0 简报第 8 项
- 原始输出：`spikes/08-session-container/results/session-probe.json`（取自 `spikes/02-mxc/results/mxc-probe.json` 的同一次探测）

## 背景
总方案暂不采用会话容器，原因有三：仍是实验后端；不能限制文件、网络、界面，并强制允许访问回环；没有文档化的观看方式。M0 只做一次探测并存档，不做进一步实验。调研报告曾推测：要启用它，需要管理员打开一个系统开关（「实验性代理功能」）。

## 验证方法
在第 2 项的 MXC 探测中一并读取，**没有执行 provision 或 start，也没有创建账户或会话**：
- `MxcPlatform.GetPlatformSupport()` 与 `GetAvailableBackends()`；
- `MxcContainer.Probe(null).Probes.IsolationSessionAvailable`。

## 实测结果
| 项 | 值 |
|---|---|
| 系统 | Windows 11 Pro 10.0.26200.9974 |
| SDK / 原生 | 1.1.0 / 1.1.0 |
| `GetPlatformSupport().AvailableMethods` | 含 **IsolationSession** |
| `GetAvailableBackends()` 中的 IsolationSession | 存在（Tier=null，无 capability，无警告） |
| `Probes.IsolationSessionAvailable` | **true** |
| 附带观察 | `HyperlightAvailable=true`；Wslc 后端也在列表里 |
| UAC | 无 |

## 结论
- 与调研报告的推测不同：**本机现在就报告会话容器可用**。没有用管理员开过任何开关，至少「可用性探测」这一层已经通过。
- 按官方文档，探测结果只是参考，真正 provision 时还会再校验。能否在里面运行 GUI、能否观看画面、能否做 UIA，本次都**没有验证**，属于简报范围之外。
- 总方案「暂不采用」的另外两个理由，与本机是否可用无关，仍然成立：
  - 不能限制文件、网络、界面，并强制允许访问回环；
  - 没有观看方式。

## 对总方案的修改建议
1. 第 10 节的观察项更新为：**本机 26200.9974 + SDK 1.1.0 探测可用（2026-11-30）**。
2. **需要总负责决定**：既然可用性门槛已经过了，是否在 M9（隐藏桌面）之前单独开一个探索 spike，回答调研 A.5 第 3 条的 4 个问题：
   - provision 是否需要提权；
   - 能否在会话里启动 GUI 程序；
   - 能否看到画面；
   - 会话里能否用 UIA。

   如果要开，这个 spike 会**新建系统 Agent 账户**。这属于系统级变更，要事先征得你同意，结束后要 deprovision。
3. 如果将来采用：会话里的进程能访问回环，所以 Guard 的 MCP 管道、审批管道都要按对端 SID 拒绝 Agent 账户。好在 ADR-004 已建议全部改用命名管道 + 对端校验，不暴露 TCP，这个问题会小很多。
