# 闲思 M1 构建脚本：先 . .\scripts\env.ps1 再运行；或直接运行本脚本（会自动加载环境）。
#   .\scripts\build.ps1            Debug 构建
#   .\scripts\build.ps1 -Release   Release 构建
param([switch]$Release)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
$cfg = if ($Release) { 'Release' } else { 'Debug' }
dotnet build "$root\Xiansi.sln" -c $cfg
if ($LASTEXITCODE -ne 0) { throw "build failed ($LASTEXITCODE)" }
