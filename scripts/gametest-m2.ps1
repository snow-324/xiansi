# 闲思 M2 的游戏实测：需要你配合开一次真实游戏（正式测试要等用户同意后再做）。
# 步骤：
#   1. 关掉其他全屏程序；运行本脚本（它会先构建，然后启动真实的闲思 Supervisor/Guard/Core，每分钟一次闹钟）；
#   2. 看到「现在可以开游戏了」之后，正常打开一个游戏玩 10 分钟以上（独占全屏、无边框全屏、或者普通窗口都行，
#      本工具只读状态，不对任何窗口做输入、置顶或激活）；
#   3. 玩完后回到这个窗口按 Ctrl+C，或者在输出目录里新建一个名为 STOP 的文件；
#   4. 看 <Out>\report.md：列出每个游戏区间、命中的信号和进程、期间 Core 的推迟 / 存档记录，
#      并核对「游戏期间有没有自主唤醒」。通过 = 游戏区间内零自主周期。
#   -Minutes 是最长时长（默认 180 分钟）。输出必须在 D:\Xiansi\_spike\m2-*\ 下。
param([string]$Out = '', [double]$Minutes = 180)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
dotnet build "$root\Xiansi.sln" -c Debug
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }
if ($Out -eq '') { $Out = "D:\Xiansi\_spike\m2-gametest-$(Get-Date -Format 'yyyyMMdd-HHmmss')" }
& "$root\tests\Xiansi.Acceptance\bin\Debug\net10.0-windows\Xiansi.Acceptance.exe" gametest --out $Out --minutes "$Minutes"
exit $LASTEXITCODE
