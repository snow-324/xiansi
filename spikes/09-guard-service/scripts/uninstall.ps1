param(
    [string]$UserSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
)

$ErrorActionPreference = "Stop"

# 检查已提权（绝不自行触发 UAC）
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "uninstall.ps1 必须在管理员 PowerShell 中运行。请手动打开管理员 PowerShell 后重试（本脚本不会自行提权）。"
    exit 1
}

$serviceName = "XiansiGuardSpike"
$eventSource = "Xiansi.Guard.Spike"
$programDir = "C:\Program Files\XiansiSpike"
$dataDir = "D:\XiansiGuardSpike"
$resultsDir = "D:\Xiansi\_spike\m7-0\results"

if (-not (Test-Path $resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}
$logFile = Join-Path $resultsDir "uninstall.log"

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

Write-Log "========== 开始卸载 M7-0 实测服务 ($serviceName) =========="
$installMetaPath = Join-Path $resultsDir "install-meta.json"
if ((-not $PSBoundParameters.ContainsKey('UserSid')) -and (Test-Path $installMetaPath)) {
    try {
        $metaObj = Get-Content -Path $installMetaPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($null -ne $metaObj -and -not [string]::IsNullOrWhiteSpace($metaObj.userSid)) {
            $UserSid = $metaObj.userSid.Trim()
            Write-Log "未显式传入 -UserSid，已从 $installMetaPath 采用记录的 userSid：$UserSid"
        }
    } catch {
        Write-Log "警告：读取 $installMetaPath 失败，回退使用当前账户 SID（$UserSid）：$($_.Exception.Message)"
    }
}
Write-Log "UserSid=$UserSid"

$showSidOut = Invoke-Logged -FilePath "sc.exe" -ArgumentList @("showsid", $serviceName) -AllowNonZero
$sidText = ($showSidOut -join "`n")
$serviceSid = ""
if ($sidText -match "(S-1-5-80-[0-9-]+)") {
    $serviceSid = $Matches[1]
    Write-Log "服务 SID：$serviceSid"
}

# 1. 停止并删除服务
$null = & sc.exe query $serviceName 2>&1
if ($LASTEXITCODE -eq 0) {
    Invoke-Logged -FilePath "sc.exe" -ArgumentList @("stop", $serviceName) -AllowNonZero | Out-Null
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        $q = & sc.exe query $serviceName 2>&1
        if (($q -join "`n") -match "STOPPED") {
            break
        }
    }
    Invoke-Logged -FilePath "sc.exe" -ArgumentList @("delete", $serviceName) | Out-Null
} else {
    Write-Log "服务 $serviceName 不存在，跳过停止与删除。"
}

# 2. 删掉事件来源与 C:\Program Files\XiansiSpike\
if ([System.Diagnostics.EventLog]::SourceExists($eventSource)) {
    Write-Log ">>> Remove-EventLog -Source $eventSource"
    Remove-EventLog -Source $eventSource
    Write-Log "已删除事件来源 $eventSource。"
} else {
    Write-Log "事件来源 $eventSource 不存在，跳过。"
}

if (Test-Path $programDir) {
    Write-Log "删除程序目录：$programDir"
    Remove-Item -Path $programDir -Recurse -Force
    Write-Log "已删除 $programDir。"
} else {
    Write-Log "程序目录 $programDir 不存在，跳过。"
}

# 3. 数据目录不删除：把属主改回当前用户、授当前用户完全控制、去掉服务 SID 的 ACE，原样交还
if (Test-Path $dataDir) {
    Write-Log "保留数据目录 $dataDir，将属主和完全控制权交还给 $UserSid ..."
    Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir, "/setowner", "*$UserSid", "/T", "/C") | Out-Null
    Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir, "/grant", "*$($UserSid):(OI)(CI)F", "/T", "/C") | Out-Null
    if (-not [string]::IsNullOrWhiteSpace($serviceSid)) {
        Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir, "/remove:g", "*$serviceSid", "/T", "/C") | Out-Null
    }
    Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir) | Out-Null
    Write-Log "数据目录 $dataDir 已原样交还，未删除任何文件。"
} else {
    Write-Log "数据目录 $dataDir 不存在。"
}

# 4. 去掉结果目录上服务 SID 的 ACE
if ((Test-Path $resultsDir) -and (-not [string]::IsNullOrWhiteSpace($serviceSid))) {
    Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($resultsDir, "/remove:g", "*$serviceSid", "/T", "/C") | Out-Null
}

Write-Log "========== 卸载完成 =========="
