$ErrorActionPreference = "Stop"

# 普通脚本检查：发现自己是提权的就报错退出
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "run-user-checks.ps1 必须在普通（非管理员）PowerShell 中运行。请切换到普通 PowerShell 后重试。"
    exit 1
}

$spikeRoot = Split-Path -Parent $PSScriptRoot
$clientExe = Join-Path $spikeRoot "publish\Client\Spike.Client.exe"
$serviceExe = Join-Path $spikeRoot "publish\Service\Spike.GuardService.exe"
if (-not (Test-Path $serviceExe)) {
    $serviceExe = "C:\Program Files\XiansiSpike\Service\Spike.GuardService.exe"
}

if (-not (Test-Path $clientExe)) {
    Write-Error "未找到 $clientExe。请先按 README 第 1 步在普通 PowerShell 中构建并发布。"
    exit 2
}

$resultsDir = "D:\Xiansi\_spike\m7-0\results"
$fixturesDir = "D:\Xiansi\_spike\m7-0\fixtures"
$dataDir = "D:\XiansiGuardSpike"
if (-not (Test-Path $resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}
$logFile = Join-Path $resultsDir "run-user-checks.log"

$header = "========== [{0}] 开始执行 run-user-checks.ps1 ==========" -f (Get-Date).ToUniversalTime().ToString("o")
Write-Host $header
Add-Content -Path $logFile -Value $header -Encoding UTF8

# 电脑重启后服务是 start= demand（手动启动），这里先只读检查状态并给出提示
$qOut = & sc.exe query XiansiGuardSpike 2>&1
$qText = $qOut -join "`n"
if ($qText -notmatch "RUNNING") {
    $msg = "提示：服务 XiansiGuardSpike 当前未处于 RUNNING 状态（安装时配置为手动启动 start= demand，电脑重启后需要先在管理员 PowerShell 里执行一次 sc.exe start XiansiGuardSpike 或 restart-service.ps1）。"
    Write-Warning $msg
    Add-Content -Path $logFile -Value $msg -Encoding UTF8
    exit 3
}

$argsList = @(
    "run",
    "--pipe", "xiansi-spike",
    "--data", $dataDir,
    "--fixtures", $fixturesDir,
    "--results", $resultsDir,
    "--service-exe", $serviceExe
)

& $clientExe @argsList 2>&1 | ForEach-Object {
    Write-Host $_
    Add-Content -Path $logFile -Value $_ -Encoding UTF8
}
$code = $LASTEXITCODE

$footer = "========== [{0}] run-user-checks.ps1 结束 (exit={1}) ==========" -f (Get-Date).ToUniversalTime().ToString("o"), $code
Write-Host $footer
Add-Content -Path $logFile -Value $footer -Encoding UTF8
exit $code
