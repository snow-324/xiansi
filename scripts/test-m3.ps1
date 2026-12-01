# 闲思 M3 一键测试脚本：构建整个解决方案并运行 M3 全部测试（模拟模型服务、端到端大脑、花费控制、隐私过滤、记忆与污点传播、语义审查对抗测试、ADR-006 中文检索 Recall@5 基准）。
#   .\scripts\test-m3.ps1             构建并运行全部 M3 测试
#   .\scripts\test-m3.ps1 -Release    以 Release 配置运行
#   .\scripts\test-m3.ps1 -All        同时串联运行 M2 全部测试（不含 M1 的 coverage 脚本，那个用 scripts\test.ps1）
# 测试仅使用 D:\Xiansi\_spike\m3-tests\ 下的临时目录，不读取任何真实 API Key，不碰真实桌面/下载目录。
param([switch]$Release, [switch]$All, [switch]$SkipChaos)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
$cfg = if ($Release) { 'Release' } else { 'Debug' }

dotnet build "$root\Xiansi.sln" -c $cfg
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }

$m3Exe = "$root\tests\Xiansi.M3.Tests\bin\$cfg\net10.0-windows\Xiansi.M3.Tests.exe"
Write-Host "=== Xiansi.M3.Tests"
& $m3Exe
if ($LASTEXITCODE -ne 0) { throw "Xiansi.M3.Tests failed ($LASTEXITCODE)" }

if ($All) {
    $m2Args = @()
    if ($Release) { $m2Args += '-Release' }
    if ($SkipChaos) { $m2Args += '-SkipChaos' }
    & "$PSScriptRoot\test-m2.ps1" @m2Args
}

Write-Host 'OK: all M3 tests passed.'
