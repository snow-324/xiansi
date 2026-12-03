param(
    [string]$UserSid = ([System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value),
    [string]$Proxy = ""
)

$ErrorActionPreference = "Stop"

# 1. 检查已提权（绝不自行触发 UAC）
$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Error "install.ps1 必须在管理员 PowerShell 中运行。请手动打开管理员 PowerShell 后重试（本脚本不会自行提权）。"
    exit 1
}

$serviceName = "XiansiGuardSpike"
$eventSource = "Xiansi.Guard.Spike"
$programDir = "C:\Program Files\XiansiSpike"
$serviceBinDir = Join-Path $programDir "Service"
$confirmBinDir = Join-Path $programDir "Confirm"
$dataDir = "D:\XiansiGuardSpike"
$resultsDir = "D:\Xiansi\_spike\m7-0\results"
$spikeRoot = Split-Path -Parent $PSScriptRoot
$publishRoot = Join-Path $spikeRoot "publish"
$srcService = Join-Path $publishRoot "Service"
$srcConfirm = Join-Path $publishRoot "Confirm"

if (-not (Test-Path $resultsDir)) {
    New-Item -ItemType Directory -Path $resultsDir -Force | Out-Null
}
$logFile = Join-Path $resultsDir "install.log"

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
        Write-Log "    $o"
    }
    Write-Log "<<< exit=$code"
    if (-not $AllowNonZero -and $code -ne 0) {
        throw "命令失败 (exit=$code): $cmdText"
    }
    return ,$output
}

Write-Log "========== 开始安装 M7-0 实测服务 ($serviceName) =========="
Write-Log "UserSid=$UserSid; Proxy=$Proxy"

# 2. 防抢注检查：数据目录已存在就中止
if (Test-Path $dataDir) {
    Write-Log "中止：数据目录 $dataDir 已存在。为防普通用户抢注，请先核查属主（icacls `"$dataDir`"）并在确认安全后手动移除，再重新安装。"
    Write-Error "数据目录 $dataDir 已存在，安装已中止。"
    exit 2
}

# 检查服务是否已存在
$null = & sc.exe query $serviceName 2>&1
if ($LASTEXITCODE -eq 0) {
    Write-Log "中止：服务 $serviceName 已存在。请先运行 uninstall.ps1。"
    Write-Error "服务 $serviceName 已存在，请先卸载。"
    exit 2
}

# 检查构建发布输出
if (-not (Test-Path (Join-Path $srcService "Spike.GuardService.exe")) -or -not (Test-Path (Join-Path $srcConfirm "Spike.Confirm.exe"))) {
    Write-Log "中止：未找到自包含发布输出（$srcService / $srcConfirm）。请先按 README 第 1 步在普通 PowerShell 中构建并发布。"
    Write-Error "未找到发布输出，请先在普通 PowerShell 执行 README 第 1 步构建。"
    exit 2
}

# 解析确定性服务 SID（S-1-5-80-...）
$showSidOut = Invoke-Logged -FilePath "sc.exe" -ArgumentList @("showsid", $serviceName)
$sidText = ($showSidOut -join "`n")
if ($sidText -notmatch "(S-1-5-80-[0-9-]+)") {
    throw "无法从 sc showsid 解析服务 SID：$sidText"
}
$serviceSid = $Matches[1]
Write-Log "解析到服务 SID：$serviceSid"

# 3. 复制程序到 C:\Program Files\XiansiSpike\
Write-Log "复制程序文件到 $programDir"
if (Test-Path $programDir) {
    Remove-Item -Path $programDir -Recurse -Force
}
New-Item -ItemType Directory -Path $serviceBinDir -Force | Out-Null
New-Item -ItemType Directory -Path $confirmBinDir -Force | Out-Null
Copy-Item -Path (Join-Path $srcService "*") -Destination $serviceBinDir -Recurse -Force
Copy-Item -Path (Join-Path $srcConfirm "*") -Destination $confirmBinDir -Recurse -Force
Write-Log "已复制 Service 与 Confirm 程序到 $programDir"

# 4. 先创建服务并激活 sidtype unrestricted（Windows 必须先注册并激活服务 SID，icacls 才能解析 *S-1-5-80-...）
# Windows PowerShell 5.1 向原生命令传递内嵌双引号时须用 \" 转义，保证 sc.exe 注册正确的带引号路径
$serviceExeInstalled = Join-Path $serviceBinDir "Spike.GuardService.exe"
$binPathCmd = "\`"$serviceExeInstalled\`" service --data \`"$dataDir\`" --results \`"$resultsDir\`" --pipe xiansi-spike --user-sid $UserSid"
if (-not [string]::IsNullOrWhiteSpace($Proxy)) {
    $binPathCmd = "$binPathCmd --proxy \`"$Proxy\`""
}

Invoke-Logged -FilePath "sc.exe" -ArgumentList @(
    "create", $serviceName,
    "binPath=", $binPathCmd,
    "start=", "demand",
    "obj=", "NT SERVICE\$serviceName",
    "DisplayName=", "Xiansi Guard Service Spike"
) | Out-Null
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("qc", $serviceName) | Out-Null

# 5. sc.exe sidtype unrestricted（激活服务 SID 映射）
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("sidtype", $serviceName, "unrestricted") | Out-Null
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("showsid", $serviceName) | Out-Null

# 6. sc.exe privs 裁剪特权
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("privs", $serviceName, "SeChangeNotifyPrivilege/SeImpersonatePrivilege") | Out-Null

# 7. sc.exe sdshow 保存默认 SDDL，并合并默认 S: 审计部分后 sc.exe sdset
$sdShowBefore = Invoke-Logged -FilePath "sc.exe" -ArgumentList @("sdshow", $serviceName)
$origSddl = (($sdShowBefore | ForEach-Object { $_.ToString().Trim() }) | Where-Object { $_ -ne "" }) -join ""
Write-Log "默认 SDDL：$origSddl"

$saclPart = ""
if ($origSddl -match "(S:[A-Z]*\(.*\))$") {
    $saclPart = $Matches[1]
    Write-Log "提取到默认 SACL 部分：$saclPart"
} else {
    Write-Log "默认 SDDL 未包含 S: 审计部分。"
}

$newDacl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)"
$appliedSddl = $newDacl + $saclPart
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("sdset", $serviceName, $appliedSddl) | Out-Null
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("sdshow", $serviceName) | Out-Null

# 8. sc.exe failure 与 failureflag
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("failure", $serviceName, "reset=", "86400", "actions=", "restart/5000/restart/15000/restart/60000") | Out-Null
Invoke-Logged -FilePath "sc.exe" -ArgumentList @("failureflag", $serviceName, "1") | Out-Null

# 9. 建数据目录，属主设为 Administrators，关闭继承并只授三方权限（此时服务 SID 已激活）
New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir, "/setowner", "*S-1-5-32-544") | Out-Null
Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*$($serviceSid):(OI)(CI)M") | Out-Null
New-Item -ItemType Directory -Path (Join-Path $dataDir "state") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $dataDir "quarantine") -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $dataDir "snapshots") -Force | Out-Null
Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir, "/setowner", "*S-1-5-32-544", "/T", "/C") | Out-Null
Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($dataDir) | Out-Null

# 10. 注册事件来源
if (-not [System.Diagnostics.EventLog]::SourceExists($eventSource)) {
    Write-Log ">>> New-EventLog -LogName Application -Source $eventSource"
    New-EventLog -LogName Application -Source $eventSource
    Write-Log "事件来源 $eventSource 已注册。"
} else {
    Write-Log "事件来源 $eventSource 已存在，跳过注册。"
}

# 11. 给结果目录加服务 SID 与安装用户的修改权限（避免管理员首次建目录后普通用户写日志受阻）
Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($resultsDir, "/grant", "*$($serviceSid):(OI)(CI)M") | Out-Null
Invoke-Logged -FilePath "icacls.exe" -ArgumentList @($resultsDir, "/grant", "*$($UserSid):(OI)(CI)M") | Out-Null

# 记录安装元数据
$meta = [ordered]@{
    installedAtUtc = (Get-Date).ToUniversalTime().ToString("o")
    serviceName = $serviceName
    serviceSid = $serviceSid
    userSid = $UserSid
    proxy = $Proxy
    programDir = $programDir
    dataDir = $dataDir
    resultsDir = $resultsDir
    originalSddl = $origSddl
    appliedSddl = $appliedSddl
}
$metaJson = $meta | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText((Join-Path $resultsDir "install-meta.json"), $metaJson, (New-Object System.Text.UTF8Encoding($false)))

# 12. 启动服务并等待 RUNNING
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
    throw "服务在 15 秒内未进入 RUNNING 状态，请查看 $resultsDir\service-startup-error.log"
}

$identityPath = Join-Path $resultsDir "service-identity.json"
if (Test-Path $identityPath) {
    Write-Log "已确认服务自报文件生成：$identityPath"
} else {
    Write-Log "警告：服务已启动但未找到 $identityPath，请检查权限或日志。"
}

Write-Log "========== 安装并启动完成 =========="
