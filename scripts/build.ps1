# 闲思构建脚本：先 . .\scripts\env.ps1 再运行；或直接运行本脚本（会自动加载环境）。
#   .\scripts\build.ps1            Debug 构建 + 二进制扫描
#   .\scripts\build.ps1 -Release   Release 构建 + 二进制扫描
param([switch]$Release)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
$cfg = if ($Release) { 'Release' } else { 'Debug' }

dotnet build "$root\Xiansi.sln" -c $cfg
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }

$binScan = Join-Path $root "tools\Xiansi.BinScan\bin\$cfg\net10.0-windows\Xiansi.BinScan.exe"
$allowlist = Join-Path $root 'security\native-api-allowlist.json'
if (-not (Test-Path $binScan)) { throw "binary scanner not found: $binScan" }

$scanDirs = @(
    (Join-Path $root "src\Xiansi.Guard\bin\$cfg\net10.0-windows"),
    (Join-Path $root "src\Xiansi.Core\bin\$cfg\net10.0-windows"),
    (Join-Path $root "src\Xiansi.Supervisor\bin\$cfg\net10.0-windows"),
    (Join-Path $root "src\Xiansi.Shell\bin\$cfg\net10.0-windows"),
    (Join-Path $root "src\Xiansi.Agent\bin\$cfg\net10.0-windows"),
    (Join-Path $root "src\Xiansi.Confirm\bin\$cfg\net10.0-windows")
)
$scanArgs = @()
foreach ($d in $scanDirs) { $scanArgs += @('--dir', $d) }
$scanArgs += @('--allowlist', $allowlist, '--verbose')

Write-Host "=== Xiansi.BinScan ($cfg)"
& $binScan @scanArgs
if ($LASTEXITCODE -ne 0) { throw "binary scan failed ($LASTEXITCODE)" }
