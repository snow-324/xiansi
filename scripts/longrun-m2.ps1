# 闲思 M2 的 72 小时长跑（正式长跑要等用户同意后再启动！）。
# 用真实的 Supervisor 拉起真实的 Guard / Core / Shell（Shell 无界面），每分钟记录一次各进程的存活、内存、句柄数、线程数，
# 以及唤醒次数（按来源和状态）、重启次数、异常。结束时写 report.md（含是否通过）。
#
#   .\scripts\longrun-m2.ps1 -Smoke              # 先跑通：约 2.5 分钟（0.04 小时），确认脚本和记录都正常
#   .\scripts\longrun-m2.ps1                     # 正式：72 小时，加速闹钟（每分钟醒一次）
#   .\scripts\longrun-m2.ps1 -RealAlarms         # 正式：72 小时，真实节奏（闹钟 10 分钟起、替身定 60 分钟）
#   .\scripts\longrun-m2.ps1 -Hours 24 -Out D:\Xiansi\_spike\m2-longrun-x
# 提前结束：在输出目录里创建名为 STOP 的文件，或 Ctrl+C。
# 输出：<Out>\samples.csv、events.log、report.md、stack\（Guard、Core、Supervisor 的数据与日志）。输出必须在 D:\Xiansi\_spike\m2-*\ 下。
param([double]$Hours = 72, [string]$Out = '', [switch]$RealAlarms, [switch]$Smoke, [int]$SampleSeconds = 60)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
dotnet build "$root\Xiansi.sln" -c Debug
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }
if ($Smoke) { $Hours = 0.04; $SampleSeconds = 15 }
if ($Out -eq '') { $Out = "D:\Xiansi\_spike\m2-longrun-$(Get-Date -Format 'yyyyMMdd-HHmmss')" }
$a = @('longrun', '--out', $Out, '--hours', "$Hours", '--sample-s', "$SampleSeconds")
if ($RealAlarms) { $a += '--real-alarms' }
Write-Host ("Xiansi.Acceptance " + ($a -join ' '))
&"$root\tests\Xiansi.Acceptance\bin\Debug\net10.0-windows\Xiansi.Acceptance.exe" @a
exit $LASTEXITCODE
