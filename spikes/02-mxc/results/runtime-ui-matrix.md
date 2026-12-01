# 运行时 × UI 策略兼容性（MXC 1.1.0 ProcessContainer，本机 26200.9974，2026-11-30 实测）

| 程序 | ui.disable=true（关闭 Win32k） | ui.disable=false（isolation=container，无剪贴板/注入/桌面切换） |
|---|---|---|
| cmd.exe | 正常（exit 0） | 正常 |
| Python 3.14（复制到 D:\Xiansi\_spike\02-mxc\rt\python，-I） | **正常**（exit 0） | 正常 |
| Node 24.19（C:\Program Files\nodejs\node.exe） | 失败 0xC0000142（user32 初始化失败） | 正常 |
| Windows PowerShell 5.1 | 失败 0xC0000142 | 正常 |
| .NET 10 框架依赖程序（DOTNET_ROOT 指向只读的 D:\Xiansi\_toolchain\dotnet） | 失败 0xC0000142 | 正常 |

补充：
- Python 的 urllib 会从注册表读到系统代理 `127.0.0.1:7897`，在容器里连回环被拒（WinError 10013）。显式 `ProxyHandler({})` 后直连公网 HTTP 200。
  → 产品里要给容器内运行时显式关掉系统代理（或将来改为走 Guard 自己的出站代理）。
- 默认环境（InheritDefaultEnvironment=true 或不传 env）会把用户级环境变量带进容器，**包括 DEEPSEEK_API_KEY**（只记录了变量名，未读取值）。
