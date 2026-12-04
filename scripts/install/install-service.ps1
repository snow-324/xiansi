#Requires -Version 5.1
<#
.SYNOPSIS
    闲思 Guard Windows 服务与程序目录安装脚本（严格遵循 ADR-036 S11 顺序铁律）。
.DESCRIPTION
    1. 校验管理员权限（绝不自行弹窗提权）与 Guard 数据目录防抢注检查（已存在或为联接点立即中止）。
    2. 部署发布包到 C:\Program Files\Xiansi\ 并锁死仅 SYSTEM/Administrators 可写。
    3. 严格按 S11 顺序注册服务：sc create -> sc sidtype unrestricted -> sc privs（仅 2 项）->
       sc sdshow 备份并保留 S: SACL 后拼接 ADR-036 标准 DACL 执行 sc sdset -> sc failure / failureflag。
    4. 创建独占数据目录及 state/quarantine/snapshots/audit 子目录，用 icacls 设属主与三方最小权限。
    5. 注册事件来源 Xiansi.Guard，写入只读安装元数据 install-meta.json，启动服务。
    6. 只读核查 UAC 基线（S1），未达最高档输出中文引导，绝不修改注册表。
    支持 -DryRun：普通权限下零系统修改，完整打印所有步骤、顺序、SDDL 与命令行。
#>
param(
    [string]$SourceDir = "D:\Xiansi\_spike\release-staging",
    [string]$ProgramDir = "C:\Program Files\Xiansi",
    [string]$DataDir = "D:\XiansiGuard",
    [string]$ServiceName = "XiansiGuard",
    [string]$EventSource = "Xiansi.Guard",
    [string]$UserSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value),
    [string]$Proxy = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$StandardServiceDacl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)"
$RequiredPrivileges = "SeChangeNotifyPrivilege/SeImpersonatePrivilege"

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

function Test-IsReparsePoint {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) {
        return $false
    }
    $item = Get-Item -LiteralPath $Path -Force
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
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

function Read-UacBaseline {
    $regPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
    $enableLua = $null
    $consentAdmin = $null
    $secureDesktop = $null
    try {
        $props = Get-ItemProperty -Path $regPath -ErrorAction Stop
        $enableLua = $props.EnableLUA
        $consentAdmin = $props.ConsentPromptBehaviorAdmin
        $secureDesktop = $props.PromptOnSecureDesktop
    }
    catch {
        Write-Step "警告：只读读取 UAC 注册表基线失败：$($_.Exception.Message)"
        return
    }

    Write-Step "UAC 基线只读核查（绝不修改注册表）：EnableLUA=$enableLua, ConsentPromptBehaviorAdmin=$consentAdmin, PromptOnSecureDesktop=$secureDesktop"
    if ($enableLua -eq 1 -and $consentAdmin -eq 2 -and $secureDesktop -eq 1) {
        Write-Step "UAC 基线已达到最高档（始终通知 + 安全桌面）。"
    }
    else {
        Write-Step "【安全提示】当前 UAC 尚未达到最高档（建议 EnableLUA=1、ConsentPromptBehaviorAdmin=2、PromptOnSecureDesktop=1）。"
        Write-Step "请手动打开「控制面板 -> 用户账户 -> 更改用户账户控制设置」，将滑块拖到最顶部「始终通知」后点确定（安装器不会擅自修改系统注册表）。"
    }
}

Write-Step "========== 开始安装闲思 Guard 服务 ($ServiceName) =========="
Write-Step "SourceDir=$SourceDir | ProgramDir=$ProgramDir | DataDir=$DataDir | UserSid=$UserSid"

# 步骤 1：权限与防抢注前置检查
Write-Step "[步骤 1/6] 权限检查与数据目录防抢注前置检查"
if (-not $DryRun) {
    if (-not (Test-IsAdministrator)) {
        Write-Error "install-service.ps1 必须在管理员 PowerShell 中运行。请手动打开管理员 PowerShell 后重试（本脚本绝不会自行弹窗提权）。"
        exit 1
    }
}
else {
    Write-Step "DryRun 模式：跳过管理员硬拦截（真实安装时非管理员将直接报错退出，零 UAC）。"
}

$dataExists = Test-Path -LiteralPath $DataDir
$dataReparse = Test-IsReparsePoint -Path $DataDir
Write-Step "防抢注检查：目标数据目录 $DataDir 必须不存在且不得为联接点/符号链接（exists=$dataExists, reparse=$dataReparse）。"
if ($dataExists -or $dataReparse) {
    if (-not $DryRun) {
        Write-Error "安装已中止（防抢注）：目标数据目录 $DataDir 已存在或为联接点。请先运行 icacls `"$DataDir`" 核查属主并在确认安全后手动移除，再重新安装。"
        exit 2
    }
    Write-Step "DryRun 提示：当前检测到 $DataDir 已存在，真实安装时会立即中止并提示核查属主。"
}

if (-not $DryRun) {
    $prevEapQ = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $null = & sc.exe query $ServiceName 2>&1
    $qExit = $LASTEXITCODE
    $ErrorActionPreference = $prevEapQ
    if ($qExit -eq 0) {
        Write-Error "安装已中止：服务 $ServiceName 已存在，请先运行 uninstall-service.ps1 卸载后再安装。"
        exit 2
    }

    $guardSrcExe = Join-Path (Join-Path $SourceDir "Guard") "Xiansi.Guard.exe"
    if (-not (Test-Path -LiteralPath $guardSrcExe)) {
        Write-Error "安装已中止：未找到发布产物 $guardSrcExe，请先运行 scripts\install\publish-release.ps1。"
        exit 2
    }
}

# 解析确定性服务 SID（S-1-5-80-...）
$serviceSid = "S-1-5-80-PLACEHOLDER"
$showSidOut = Invoke-Native -FilePath "sc.exe" -ArgumentList @("showsid", $ServiceName) -AllowNonZero -AllowInDryRun
$sidText = ($showSidOut -join "`n")
if ($sidText -match "(S-1-5-80-[0-9-]+)") {
    $serviceSid = $Matches[1]
    Write-Step "解析到确定性服务 SID：$serviceSid"
}
elseif (-not $DryRun) {
    throw "无法从 sc showsid 解析服务 SID：$sidText"
}
else {
    Write-Step "DryRun 提示：使用占位服务 SID $serviceSid 演示后续步骤。"
}

# 步骤 2：部署程序文件到 C:\Program Files\Xiansi\
Write-Step "[步骤 2/6] 部署程序文件到 $ProgramDir 并收紧目录权限（仅 SYSTEM/Administrators 可写，Users 只读执行）"
if (Test-IsReparsePoint -Path $ProgramDir) {
    Write-Error "安装已中止：检测到程序目录 $ProgramDir 为符号链接或联接点（防抢注保护）。"
    exit 2
}
if (-not $DryRun) {
    if (Test-Path -LiteralPath $ProgramDir) {
        Remove-Item -LiteralPath $ProgramDir -Recurse -Force
    }
    New-Item -ItemType Directory -Path $ProgramDir -Force | Out-Null
    Copy-Item -Path (Join-Path $SourceDir "*") -Destination $ProgramDir -Recurse -Force
}
else {
    Write-Step "计划复制：$SourceDir\* -> $ProgramDir\"
}
Invoke-Native -FilePath "icacls.exe" -ArgumentList @($ProgramDir, "/setowner", "*S-1-5-32-544") | Out-Null
Invoke-Native -FilePath "icacls.exe" -ArgumentList @($ProgramDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX") | Out-Null

# 步骤 3：严格按 ADR-036 S11 顺序注册并加固 Windows 服务（先 sc create + sc sidtype unrestricted，再做数据目录 icacls）
Write-Step "[步骤 3/6] 按 ADR-036 S11 顺序注册并加固 Windows 服务 $ServiceName"
$guardInstalledExe = Join-Path (Join-Path $ProgramDir "Guard") "Xiansi.Guard.exe"
$guardConfigPath = Join-Path (Join-Path $DataDir "config") "guard.json"
$binPathCmd = "\`"$guardInstalledExe\`" service --data \`"$DataDir\`" --config \`"$guardConfigPath\`" --user-sid $UserSid"
if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
    $binPathCmd = "$binPathCmd --proxy \`"$Proxy\`""
}

Invoke-Native -FilePath "sc.exe" -ArgumentList @(
    "create", $ServiceName,
    "binPath=", $binPathCmd,
    "start=", "auto",
    "obj=", "NT SERVICE\$ServiceName",
    "DisplayName=", "Xiansi Guard Service"
) | Out-Null

# S11 铁律：必须先激活 unrestricted 服务 SID，icacls 才能解析 *S-1-5-80-...
Invoke-Native -FilePath "sc.exe" -ArgumentList @("sidtype", $ServiceName, "unrestricted") | Out-Null

# 最小特权裁剪（仅保留 2 项）
Invoke-Native -FilePath "sc.exe" -ArgumentList @("privs", $ServiceName, $RequiredPrivileges) | Out-Null

# 备份默认 SDDL 并保留 S: SACL 部分，拼接 ADR-036 标准 DACL
$origSddl = ""
$saclPart = ""
if ($DryRun) {
    Write-Step ">>> sc.exe sdshow $ServiceName"
    $saclPart = "S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)"
    Write-Step "计划提取原有 S: SACL 并与 ADR-036 标准 DACL 拼接：$StandardServiceDacl + <原S:SACL>"
}
else {
    $sdShowBefore = Invoke-Native -FilePath "sc.exe" -ArgumentList @("sdshow", $ServiceName)
    $origSddl = (($sdShowBefore | ForEach-Object { $_.ToString().Trim() }) | Where-Object { $_ -ne "" }) -join ""
    Write-Step "默认 SDDL：$origSddl"
    if ($origSddl -match "(S:[A-Z]*\(.*\))$") {
        $saclPart = $Matches[1]
        Write-Step "已保留默认 S: SACL：$saclPart"
    }
    else {
        Write-Step "默认 SDDL 未包含 S: SACL 部分。"
    }
}

$appliedSddl = $StandardServiceDacl + $saclPart
Invoke-Native -FilePath "sc.exe" -ArgumentList @("sdset", $ServiceName, $appliedSddl) | Out-Null

# 失败恢复策略
Invoke-Native -FilePath "sc.exe" -ArgumentList @("failure", $ServiceName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/60000") | Out-Null
Invoke-Native -FilePath "sc.exe" -ArgumentList @("failureflag", $ServiceName, "1") | Out-Null

# 步骤 4：创建 Guard 独占数据目录与最小权限 ACL（必须在 sc create + sc sidtype unrestricted 之后）
Write-Step "[步骤 4/6] 创建独占数据目录 $DataDir 及 config/state/quarantine/snapshots/audit 子目录并配置 icacls"
$subDirs = @("config", "state", "quarantine", "snapshots", "audit")
if (-not $DryRun) {
    New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    foreach ($sub in $subDirs) {
        New-Item -ItemType Directory -Path (Join-Path $DataDir $sub) -Force | Out-Null
    }
}
else {
    Write-Step "计划新建目录：$DataDir 以及子目录 $($subDirs -join ', ')"
}

Invoke-Native -FilePath "icacls.exe" -ArgumentList @($DataDir, "/setowner", "*S-1-5-32-544") | Out-Null
Invoke-Native -FilePath "icacls.exe" -ArgumentList @($DataDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*$($serviceSid):(OI)(CI)M") | Out-Null
Invoke-Native -FilePath "icacls.exe" -ArgumentList @($DataDir, "/setowner", "*S-1-5-32-544", "/T", "/C") | Out-Null

# 步骤 5：注册事件来源、写入只读安装元数据并启动服务
Write-Step "[步骤 5/6] 注册事件来源 $EventSource、写入安装元数据并启动服务"
if ($DryRun) {
    Write-Step ">>> New-EventLog -LogName Application -Source $EventSource"
}
else {
    if (-not [System.Diagnostics.EventLog]::SourceExists($EventSource)) {
        New-EventLog -LogName Application -Source $EventSource
        Write-Step "事件来源 $EventSource 已注册。"
    }
    else {
        Write-Step "事件来源 $EventSource 已存在，跳过注册。"
    }
}

$metaPath = Join-Path $ProgramDir "install-meta.json"
$meta = [ordered]@{
    schemaVersion  = 1
    installedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
    serviceName    = $ServiceName
    serviceSid     = $serviceSid
    userSid        = $UserSid
    programDir     = $ProgramDir
    dataDir        = $DataDir
    eventSource    = $EventSource
    proxy          = $Proxy
    originalSddl   = $origSddl
    appliedSddl    = $appliedSddl
}
if ($DryRun) {
    Write-Step "计划写入只读安装元数据：$metaPath（含 userSid=$UserSid, serviceSid=$serviceSid, dataDir=$DataDir）"
}
else {
    $metaJson = $meta | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText($metaPath, $metaJson, (New-Object System.Text.UTF8Encoding($false)))
    Write-Step "已写入安装元数据：$metaPath"
}

Invoke-Native -FilePath "sc.exe" -ArgumentList @("start", $ServiceName) | Out-Null
if (-not $DryRun) {
    $running = $false
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Milliseconds 500
        $prevEapLoop = $ErrorActionPreference
        $ErrorActionPreference = "Continue"
        $q = & sc.exe query $ServiceName 2>&1
        $ErrorActionPreference = $prevEapLoop
        if (($q -join "`n") -match "RUNNING") {
            $running = $true
            break
        }
    }
    Invoke-Native -FilePath "sc.exe" -ArgumentList @("query", $ServiceName) | Out-Null
    if (-not $running) {
        throw "服务 $ServiceName 在 15 秒内未进入 RUNNING 状态，请检查 Windows 事件日志。"
    }
}

# 步骤 6：只读核查 UAC 基线（S1）
Write-Step "[步骤 6/6] 只读核查 UAC 基线（ADR-036 S1）"
Read-UacBaseline

Write-Step "========== 安装流程完成 =========="
