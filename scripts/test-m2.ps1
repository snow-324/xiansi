# 闲思 M2 测试脚本：构建整个解决方案，然后依次跑 M2 的全部测试项目（不含 Guard 自己的 M1 测试，那个仍用 scripts\test.ps1）。
#   .\scripts\test-m2.ps1                 全部（含真实进程的端到端与混沌测试，约 2 分钟）
#   .\scripts\test-m2.ps1 -SkipChaos      跳过真实进程的测试（Supervisor.Tests 里的 EndToEndTests）
#   .\scripts\test-m2.ps1 -ChaosRounds 20 -ChaosSeed 7   加大随机强杀的轮数 / 换随机种子
# 测试只用 D:\Xiansi\_spike\m2-tests\ 下的临时目录；Guard 的分区配置指向临时目录；不读取任何 Key；不碰主桌面和键鼠。
param([switch]$SkipChaos, [int]$ChaosRounds = 8, [int]$ChaosSeed = 20261202, [switch]$Release)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
$cfg = if ($Release) { 'Release' } else { 'Debug' }
dotnet build "$root\Xiansi.sln" -c $cfg
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }
$env:XIANSI_CHAOS_ROUNDS = "$ChaosRounds"
$env:XIANSI_CHAOS_SEED = "$ChaosSeed"
$failed = @()
foreach ($p in 'Xiansi.Common.Tests', 'Xiansi.Core.Tests', 'Xiansi.Shell.Tests', 'Xiansi.Supervisor.Tests') {
    $exe = "$root\tests\$p\bin\$cfg\net10.0-windows\$p.exe"
    Write-Host "=== $p"
    $args2 = @()
    if ($SkipChaos -and $p -eq 'Xiansi.Supervisor.Tests') { $args2 = @('-notClass', 'Xiansi.Supervisor.Tests.EndToEndTests') }
    & $exe @args2
    if ($LASTEXITCODE -ne 0) { $failed += $p }
}
if ($failed.Count -gt 0) { throw "tests failed: $($failed -join ', ')" }
Write-Host 'OK: all M2 test projects passed.'
