$ErrorActionPreference = "Stop"

# 检查已提权（绝不自行触发 UAC）
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "restart-service.ps1 必须在管理员 PowerShell 中运行。请手动打开管理员 PowerShell 后重试（本脚本不会自行提权）。"
    exit 1
}

$serviceName = "XiansiGuardSpike"
$resultsDir = "D:\Xiansi\_spike\m7-0\results"
if (-not (Test-Path $resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}
$logFile = Join-Path $resultsDir "restart-service.log"

function Write-Log {
    param([string]$Message)
    $line = "[{0}] {1}" -f (Get-Date).ToUniversalTime().ToString("o"), $Message
    Write-Host $line
    Add-Content -Path $logFile -Value $line -Encoding UTF8
}

function Invoke-Logged {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList,
        [switch]$AllowNonZero
    )
    $cmdText = "$FilePath " + ($ArgumentList -join " ")
    Write-Log ">>> $cmdText"
    $output = & $FilePath @ArgumentList 2>&1
    $code = $LASTEXITCODE
    foreach ($o in $output) {
        Write-Log "    $o"
    }
    Write-Log "<<< exit=$code"
    if (-not $AllowNonZero -and $code -ne 0) {
        throw "命令失败 (exit=$code): $cmdText"
    }
    return ,$output
}

Write-Log "========== 开始重启服务 $serviceName =========="

Invoke-Logged -FilePath "sc.exe" -ArgumentList @("stop", $serviceName) -AllowNonZero | Out-Null
$stopped = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 500
    $q = & sc.exe query $serviceName 2>&1
    if (($q -join "`n") -match "STOPPED") {
        $stopped = $true
        break
    }
}
if (-not $stopped) {
    throw "等待服务停止超时（15 秒）。"
}
Write-Log "服务已停止。"

Invoke-Logged -FilePath "sc.exe" -ArgumentList @("start", $serviceName) | Out-Null
$running = $false
for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 500
    $q = & sc.exe query $serviceName 2>&1
    if (($q -join "`n") -match "RUNNING") {
        $running = $true
        break
    }
}
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("query", $serviceName) | Out-Null
if (-not $running) {
    throw "等待服务重新启动超时（15 秒）。"
}

$dpapiHistory = Join-Path $resultsDir "dpapi-history.jsonl"
if (Test-Path $dpapiHistory) {
    $lastLine = Get-Content -Path $dpapiHistory -Tail 1 -Encoding UTF8
    Write-Log "最新 DPAPI 启动解密记录：$lastLine"
}

Write-Log "========== 重启服务完成 =========="
