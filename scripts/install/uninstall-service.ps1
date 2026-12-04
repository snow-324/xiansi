#Requires -Version 5.1
<#
.SYNOPSIS
    闲思 Guard Windows 服务与程序目录卸载脚本（严格遵循 ADR-036 S11 顺序铁律）。
.DESCRIPTION
    1. 校验管理员权限（绝不自行弹窗提权）；优先从 install-meta.json 读取安装用户 SID 与服务 SID。
    2. 严格按 S11 顺序先 sc stop 并轮询等待 STOPPED（此时绝不删服务，保持服务 SID 活动态）。
    3. 绝不删除 Guard 数据目录：把属主与完全控制权交还安装用户，并调用 icacls /remove:g 清理服务 ACE。
    4. 最后执行 sc delete 删除服务、移除事件来源 Xiansi.Guard、清理 C:\Program Files\Xiansi\。
    支持 -DryRun：普通权限下零系统修改，完整打印卸载步骤与命令行。
#>
param(
    [string]$ProgramDir = "C:\Program Files\Xiansi",
    [string]$DataDir = "D:\XiansiGuard",
    [string]$ServiceName = "XiansiGuard",
    [string]$EventSource = "Xiansi.Guard",
    [string]$UserSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value),
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

function Write-Step {
    param([string]$Message)
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    $prefix = if ($DryRun) { "[DRY-RUN] " } else { "" }
    Write-Host "[$ts] $prefix$Message"
}

function Test-IsAdministrator {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Invoke-Native {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList,
        [switch]$AllowNonZero,
        [switch]$AllowInDryRun
    )
    $cmdText = "$FilePath " + ($ArgumentList -join " ")
    Write-Step ">>> $cmdText"
    if ($DryRun -and (-not $AllowInDryRun)) {
        return ,@()
    }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $output = & $FilePath @ArgumentList 2>&1
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    foreach ($o in $output) {
        Write-Step "    $o"
    }
    Write-Step "<<< exit=$code"
    if (-not $AllowNonZero -and $code -ne 0) {
        throw "命令失败 (exit=$code): $cmdText"
    }
    return ,$output
}

Write-Step "========== 开始卸载闲思 Guard 服务 ($ServiceName) =========="

# 步骤 1：权限检查与读取安装元数据
Write-Step "[步骤 1/4] 管理员权限检查与读取安装元数据"
if (-not $DryRun) {
    if (-not (Test-IsAdministrator)) {
        Write-Error "uninstall-service.ps1 必须在管理员 PowerShell 中运行。请手动打开管理员 PowerShell 后重试（本脚本绝不会自行弹窗提权）。"
        exit 1
    }
}
else {
    Write-Step "DryRun 模式：跳过管理员硬拦截（真实卸载时非管理员将直接报错退出，零 UAC）。"
}

$serviceSid = ""
$metaPath = Join-Path $ProgramDir "install-meta.json"
if (Test-Path -LiteralPath $metaPath) {
    try {
        $metaObj = Get-Content -LiteralPath $metaPath -Raw -Encoding UTF8 | ConvertFrom-Json
        if ((-not $PSBoundParameters.ContainsKey("UserSid")) -and $null -ne $metaObj -and (-not [string]::IsNullOrWhiteSpace($metaObj.userSid))) {
            $UserSid = $metaObj.userSid.Trim()
            Write-Step "已从 $metaPath 恢复安装用户 SID：$UserSid"
        }
        if ($null -ne $metaObj -and (-not [string]::IsNullOrWhiteSpace($metaObj.serviceSid))) {
            $serviceSid = $metaObj.serviceSid.Trim()
            Write-Step "已从 $metaPath 恢复服务 SID：$serviceSid"
        }
    }
    catch {
        Write-Step "警告：读取 $metaPath 失败，回退使用当前账户 SID（$UserSid）：$($_.Exception.Message)"
    }
}

if ([string]::IsNullOrWhiteSpace($serviceSid)) {
    $showSidOut = Invoke-Native -FilePath "sc.exe" -ArgumentList @("showsid", $ServiceName) -AllowNonZero -AllowInDryRun
    $sidText = ($showSidOut -join "`n")
    if ($sidText -match "(S-1-5-80-[0-9-]+)") {
        $serviceSid = $Matches[1]
        Write-Step "从 sc showsid 解析到服务 SID：$serviceSid"
    }
    elseif ($DryRun) {
        $serviceSid = "S-1-5-80-PLACEHOLDER"
        Write-Step "DryRun 提示：使用占位服务 SID $serviceSid 演示清理 ACE 步骤。"
    }
}

# 步骤 2：S11 铁律——先停止服务并等待 STOPPED，此时绝不删除服务以维持服务 SID 活动态
Write-Step "[步骤 2/4] 停止服务 $ServiceName 并等待 STOPPED（暂不删除服务，保持服务 SID 活动态）"
$serviceExists = $DryRun
if (-not $DryRun) {
    $prevEapQ = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $null = & sc.exe query $ServiceName 2>&1
    $qExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEapQ
    $serviceExists = ($qExit -eq 0)
}

if ($serviceExists) {
    Invoke-Native -FilePath "sc.exe" -ArgumentList @("stop", $ServiceName) -AllowNonZero | Out-Null
    if (-not $DryRun) {
        for ($i = 0; $i -lt 30; $i++) {
            Start-Sleep -Milliseconds 500
            $prevEapLoop = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $q = & sc.exe query $ServiceName 2>&1
            $ErrorActionPreference = $prevEapLoop
            if (($q -join "`n") -match "STOPPED") {
                break
            }
        }
        Invoke-Native -FilePath "sc.exe" -ArgumentList @("query", $ServiceName) -AllowNonZero | Out-Null
    }
    else {
        Write-Step "计划轮询 sc.exe query $ServiceName 直到进入 STOPPED 状态。"
    }
}
else {
    Write-Step "服务 $ServiceName 不存在，跳过停止。"
}

# 步骤 3：保留数据目录并安全归还安装用户，趁服务 SID 仍活动清理服务 ACE（绝不删除数据目录！）
Write-Step "[步骤 3/4] 保留数据目录 $DataDir（绝不删除），归还属主与完全控制权给 $UserSid 并移除服务 ACE"
if ($DryRun -or (Test-Path -LiteralPath $DataDir)) {
    Invoke-Native -FilePath "icacls.exe" -ArgumentList @($DataDir, "/setowner", "*$UserSid", "/T", "/C") | Out-Null
    Invoke-Native -FilePath "icacls.exe" -ArgumentList @($DataDir, "/grant", "*$($UserSid):(OI)(CI)F", "/T", "/C") | Out-Null
    if (-not [string]::IsNullOrWhiteSpace($serviceSid)) {
        Invoke-Native -FilePath "icacls.exe" -ArgumentList @($DataDir, "/remove:g", "*$serviceSid", "/T", "/C") -AllowNonZero | Out-Null
    }
    Write-Step "数据目录 $DataDir 已保留并归还安装用户，未删除任何用户数据。"
}
else {
    Write-Step "数据目录 $DataDir 不存在，跳过归还。"
}

# 步骤 4：最后删除服务、移除事件来源、清理程序目录 C:\Program Files\Xiansi\
Write-Step "[步骤 4/4] 收尾清理：删除服务、移除事件来源并清理程序目录 $ProgramDir"
if ($serviceExists) {
    Invoke-Native -FilePath "sc.exe" -ArgumentList @("delete", $ServiceName) | Out-Null
}

if ($DryRun) {
    Write-Step ">>> Remove-EventLog -Source $EventSource"
}
else {
    if ([System.Diagnostics.EventLog]::SourceExists($EventSource)) {
        Remove-EventLog -Source $EventSource
        Write-Step "已移除事件来源 $EventSource。"
    }
    else {
        Write-Step "事件来源 $EventSource 不存在，跳过。"
    }
}

$normProgram = [System.IO.Path]::GetFullPath($ProgramDir).TrimEnd('\')
$normData = [System.IO.Path]::GetFullPath($DataDir).TrimEnd('\')
if ($normProgram -ieq $normData) {
    throw "安全中止：ProgramDir 与 DataDir 相同（$normProgram），拒绝清理以避免误删数据目录。"
}
if ($normData.StartsWith($normProgram + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "安全中止：ProgramDir（$normProgram）为 DataDir（$normData）的父目录，拒绝清理以避免误删数据目录。"
}

if ($DryRun) {
    Write-Step "计划清理程序目录：$ProgramDir（不触碰数据目录 $DataDir）"
}
elseif (Test-Path -LiteralPath $ProgramDir) {
    Remove-Item -LiteralPath $ProgramDir -Recurse -Force
    Write-Step "已清理程序目录：$ProgramDir"
}
else {
    Write-Step "程序目录 $ProgramDir 不存在，跳过。"
}

Write-Step "========== 卸载流程完成 =========="
