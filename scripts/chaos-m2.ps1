# 闲思 M2 混沌测试（单独加大力度）：随机强杀 Guard / Core / Shell / Supervisor，检查能恢复、无孤儿进程、闹钟不丢。
#   .\scripts\chaos-m2.ps1                    # 3 个种子 × 12 轮
#   .\scripts\chaos-m2.ps1 -Seeds 1,2,3,4,5 -Rounds 20
param([int[]]$Seeds = @(11, 22, 33), [int]$Rounds = 12)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
dotnet build "$root\Xiansi.sln" -c Debug
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }
$exe = "$root\tests\Xiansi.Supervisor.Tests\bin\Debug\net10.0-windows\Xiansi.Supervisor.Tests.exe"
$bad = @()
foreach ($s in $Seeds) {
    $env:XIANSI_CHAOS_SEED = "$s"; $env:XIANSI_CHAOS_ROUNDS = "$Rounds"
    Write-Host "=== seed $s, $Rounds rounds"
    & $exe -method 'Xiansi.Supervisor.Tests.EndToEndTests.Random_kill_storm_recovers_every_time_leaves_no_orphans_and_loses_no_alarm'
    if ($LASTEXITCODE -ne 0) { $bad += $s }
}
if ($bad.Count -gt 0) { throw "chaos failed for seeds: $($bad -join ', ')" }
Write-Host 'OK: chaos passed for all seeds.'
