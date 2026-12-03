$ErrorActionPreference = "Stop"

# 普通脚本检查：发现自己是提权的就报错退出
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "confirm-test.ps1 必须在普通（非管理员）PowerShell 中运行。请切换到普通 PowerShell 后重试。"
    exit 1
}

$spikeRoot = Split-Path -Parent $PSScriptRoot
$clientExe = Join-Path $spikeRoot "publish\Client\Spike.Client.exe"
$confirmExe = "C:\Program Files\XiansiSpike\Confirm\Spike.Confirm.exe"

if (-not (Test-Path $clientExe)) {
    Write-Error "未找到 $clientExe。请先按 README 第 1 步在普通 PowerShell 中构建并发布。"
    exit 2
}

$resultsDir = "D:\Xiansi\_spike\m7-0\results"
if (-not (Test-Path $resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}
$logFile = Join-Path $resultsDir "confirm-test.log"

$header = "========== [{0}] 开始执行 confirm-test.ps1（S9 提权确认） ==========" -f (Get-Date).ToUniversalTime().ToString("o")
Write-Host $header
Add-Content -Path $logFile -Value $header -Encoding UTF8

Write-Host ""
Write-Host "操作说明："
Write-Host "  1. 程序会先自动执行反例一（普通权限自行确认，预期被服务拒绝）；"
Write-Host "  2. 随后弹出一次 UAC 框请求提权运行 C:\Program Files\XiansiSpike\Confirm\Spike.Confirm.exe，请点击「是」；"
Write-Host "  3. 提权后的新窗口会向服务取回动作摘要并显示，同时普通客户端会自动测试反例二（OpenProcess VM_READ 被拒）；"
Write-Host "  4. 请在新窗口核对摘要后输入 y 并按回车。"
Write-Host ""

$argsList = @(
    "confirm-test",
    "--pipe", "xiansi-spike",
    "--results", $resultsDir,
    "--confirm-exe", $confirmExe
)

& $clientExe @argsList 2>&1 | ForEach-Object {
    Write-Host $_
    Add-Content -Path $logFile -Value $_ -Encoding UTF8
}
$code = $LASTEXITCODE

$footer = "========== [{0}] confirm-test.ps1 结束 (exit={1}) ==========" -f (Get-Date).ToUniversalTime().ToString("o"), $code
Write-Host $footer
Add-Content -Path $logFile -Value $footer -Encoding UTF8
exit $code
