# 闲思（Xiansi）

常驻 Windows 主力机的自主数字生命。C# / .NET 10，外壳 WPF + WebView2，界面 React。
总纲：`docs/00-项目总方案.md`。按需查阅：本阶段简报 `docs/briefs/`、决策 `docs/adr/`、上阶段交接 `docs/handoff/`。

## 硬规则
- 用中文与用户沟通。
- 只有两类事需要管理员权限，都由用户本人点 UAC：安装、卸载、升级闲思；打开全权限、改安全配置、解除完整性锁定时的确认（总方案第 56 条）。除此之外全程免管理员：开发和测试一律用普通进程运行 Guard，提权确认在测试里用替身；执行方和总负责都不准触发 UAC，出现 UAC 立即停下说明。下载或安装任何东西前，先说明名称、来源和大小，经同意后再做；下载内容放 D 盘。
- 开发和测试只用临时目录（`D:\Xiansi\_spike\` 或测试夹具），不读写真实的桌面、下载等个人目录。
- 不在用户主桌面上做界面自动化；不调用输入注入 API（SendInput、SetCursorPos、SetForegroundWindow、SwitchDesktop、SetWindowsHookEx 等）。
- 不读取、不使用任何真实 Key（包括 `DEEPSEEK_API_KEY`）；代码、日志、测试快照里不出现 Key 或登录态；平台发言类测试只用模拟服务。
- 改动 Guard / Sandbox / Browser / Connectors 时必须附对抗测试，不得删除或放宽已有测试。新工具或平台动作必须先在 Guard 登记，否则默认拒绝。
- 总方案只由总负责会话维护，执行会话不改；偏离总方案时先写 ADR。git 提交前先问用户。

## 构建与测试
- PowerShell，在仓库根目录先运行 `. .\scripts\env.ps1`。然后用 `.\scripts\build.ps1` 构建，或用 `.\scripts\test.ps1` 一次完成构建、全部测试和覆盖率报告；策略核心的分支覆盖不到 100% 时，这个脚本会失败。
- Git Bash：先 `source scripts/env.sh`，再运行 `dotnet build Xiansi.sln`。
- 单独跑一个测试类：`tests\Xiansi.Guard.Tests\bin\Debug\net10.0-windows\Xiansi.Guard.Tests.exe -class <完整类名>`（`dotnet test` 的过滤参数在本项目里不起作用）。

## 交付
代码 + 测试 + `docs/handoff/<阶段>.md`（写明做了什么、没做什么、已知问题、下一步）。
