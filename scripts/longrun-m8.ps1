# 闲思 M8-2 7 天无人值守长跑监控与验收脚本（零 UAC，严禁触碰真实桌面/下载/回收站）
# 用法：
#   短时冒烟模式：.\scripts\longrun-m8.ps1 -DurationMinutes 2 -IntervalSeconds 10
#   7 天正式模式：.\scripts\longrun-m8.ps1                  (默认 -DurationHours 168 -IntervalSeconds 300)
# 提前结束：在 D:\Xiansi\_spike\longrun-m8\ 下创建 STOP 文件，或按 Ctrl+C。
# 输出：严格写入 D:\Xiansi\_spike\longrun-m8\（metrics.jsonl、report.md 与隔离的 stack\ 目录）。

param(
    [double]$DurationHours = 168,
    [double]$DurationMinutes = 0,
    [int]$IntervalSeconds = 300,
    [string]$OutputRoot = 'D:\Xiansi\_spike\longrun-m8',
    [switch]$RealAlarms,
    [switch]$SkipBuild
)

$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"

$repoRoot = Split-Path -Parent $PSScriptRoot
$allowedPrefix = [System.IO.Path]::GetFullPath('D:\Xiansi\_spike\longrun-m8').TrimEnd('\')
$resolvedOut = [System.IO.Path]::GetFullPath($OutputRoot).TrimEnd('\')
if (-not ($resolvedOut.Equals($allowedPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
          $resolvedOut.StartsWith($allowedPrefix + '\', [System.StringComparison]::OrdinalIgnoreCase))) {
    throw "输出目录必须严格位于 $allowedPrefix 下，拒绝写入：$resolvedOut"
}

if ($IntervalSeconds -lt 1) {
    throw "IntervalSeconds 必须 >= 1"
}

$totalSeconds = if ($DurationMinutes -gt 0) {
    [Math]::Ceiling($DurationMinutes * 60.0)
} else {
    [Math]::Ceiling($DurationHours * 3600.0)
}
if ($totalSeconds -lt 1) {
    throw "运行时长必须大于 0"
}

$isSmoke = ($DurationMinutes -gt 0 -and $DurationMinutes -le 30)

if (-not $SkipBuild) {
    Write-Host "=== 构建 Xiansi.sln (Debug) ==="
    dotnet build "$repoRoot\Xiansi.sln" -c Debug --nologo
    if ($LASTEXITCODE -ne 0) {
        throw "dotnet build failed ($LASTEXITCODE)"
    }
}

$guardExe = Join-Path $repoRoot 'src\Xiansi.Guard\bin\Debug\net10.0-windows\Xiansi.Guard.exe'
$coreExe = Join-Path $repoRoot 'src\Xiansi.Core\bin\Debug\net10.0-windows\Xiansi.Core.exe'
$shellExe = Join-Path $repoRoot 'src\Xiansi.Shell\bin\Debug\net10.0-windows\Xiansi.Shell.exe'
$supExe = Join-Path $repoRoot 'src\Xiansi.Supervisor\bin\Debug\net10.0-windows\Xiansi.Supervisor.exe'

foreach ($exe in @($guardExe, $coreExe, $shellExe, $supExe)) {
    if (-not (Test-Path $exe)) {
        throw "未找到可执行文件：$exe"
    }
}

New-Item -ItemType Directory -Force -Path $resolvedOut | Out-Null
$stopFile = Join-Path $resolvedOut 'STOP'
if (Test-Path $stopFile) {
    Remove-Item -Force $stopFile
}

$metricsPath = Join-Path $resolvedOut 'metrics.jsonl'
$reportPath = Join-Path $resolvedOut 'report.md'
$stackDir = Join-Path $resolvedOut 'stack'
if (Test-Path $stackDir) {
    Remove-Item -Recurse -Force $stackDir
}

foreach ($sub in @('guard', 'guardcfg', 'core', 'shell', 'supervisor', 'Desktop', 'Downloads', 'playground', 'forbidden', 'profile', 'deliverables')) {
    New-Item -ItemType Directory -Force -Path (Join-Path $stackDir $sub) | Out-Null
}

$guardData = Join-Path $stackDir 'guard'
$guardCfg = Join-Path $stackDir 'guardcfg\guard.json'

Write-Host "=== 初始化隔离 Guard 配置（仅位于 $stackDir） ==="
& $guardExe init-config `
    --out $guardCfg `
    --data $guardData `
    --desktop (Join-Path $stackDir 'Desktop') `
    --downloads (Join-Path $stackDir 'Downloads') `
    --playground (Join-Path $stackDir 'playground') `
    --quarantine (Join-Path $guardData 'quarantine') `
    --forbidden (Join-Path $stackDir 'forbidden') `
    --profile (Join-Path $stackDir 'profile')
if ($LASTEXITCODE -ne 0) {
    throw "guard init-config failed ($LASTEXITCODE)"
}

$pipeSuffix = 'm8lr' + (Get-Date -Format 'HHmmss')
$supArgs = @(
    'run',
    '--data-root', $stackDir,
    '--guard-exe', $guardExe,
    '--core-exe', $coreExe,
    '--shell-exe', $shellExe,
    '--guard-config', $guardCfg,
    '--pipe-suffix', $pipeSuffix,
    '--start-reason', 'boot',
    '--shell-headless',
    '--guard-arg', '--event-log',
    '--guard-arg', 'off',
    '--core-arg', '--playground',
    '--core-arg', (Join-Path $stackDir 'playground'),
    '--core-arg', '--deliverables-root',
    '--core-arg', (Join-Path $stackDir 'deliverables')
)

if ($isSmoke -and -not $RealAlarms) {
    $supArgs += @(
        '--core-arg', '--test-short-alarm',
        '--core-arg', '15',
        '--core-arg', '--stub-alarm-minutes',
        '--core-arg', '0.5'
    )
}

function Read-LogLinesSafe([string]$path) {
    if (-not (Test-Path $path)) { return @() }
    try {
        $fs = [System.IO.File]::Open($path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
        try {
            $sr = New-Object System.IO.StreamReader($fs, [System.Text.Encoding]::UTF8)
            $content = $sr.ReadToEnd()
            if ([string]::IsNullOrEmpty($content)) { return @() }
            return $content -split "`r?`n"
        } finally {
            $fs.Dispose()
        }
    } catch {
        return @()
    }
}

function Get-FileSizeBytes([string]$path) {
    if (Test-Path $path) {
        return [int64](Get-Item $path).Length
    }
    return [int64]0
}

function Sample-ProcessMetrics($procId) {
    if ($null -eq $procId) {
        return [ordered]@{
            pid = $null
            alive = $false
            working_set_mb = 0.0
            private_mb = 0.0
            handles = 0
        }
    }
    $idNum = [int]$procId
    try {
        $p = Get-Process -Id $idNum -ErrorAction Stop
        return [ordered]@{
            pid = $p.Id
            alive = (-not $p.HasExited)
            working_set_mb = [Math]::Round($p.WorkingSet64 / 1MB, 2)
            private_mb = [Math]::Round($p.PrivateMemorySize64 / 1MB, 2)
            handles = [int]$p.HandleCount
        }
    } catch {
        return [ordered]@{
            pid = $idNum
            alive = $false
            working_set_mb = 0.0
            private_mb = 0.0
            handles = 0
        }
    }
}

$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($metricsPath, '', $utf8NoBom)

$startedUtc = [DateTimeOffset]::UtcNow
Write-Host "=== 启动隔离栈：Supervisor -> Guard / Core / Shell (Headless) ==="
Write-Host "    输出目录：$resolvedOut"
Write-Host "    目标时长：$totalSeconds 秒 | 采样间隔：$IntervalSeconds 秒 | 模式：$(if ($isSmoke) { '冒烟' } else { '7天长跑' })"

$quotedSupArgs = ($supArgs | ForEach-Object {
    if ($_ -match '\s') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ }
}) -join ' '
$supProc = Start-Process -FilePath $supExe -ArgumentList $quotedSupArgs -PassThru -WindowStyle Hidden
$samples = New-Object System.Collections.Generic.List[object]
$supLogPath = Join-Path $stackDir 'supervisor\supervisor.log'
$guardDbPath = Join-Path $stackDir 'guard\guard.db'
$coreDbPath = Join-Path $stackDir 'core\core.db'

# 等待子进程完成首次拉起（最多 15 秒）
$readyDeadline = [DateTimeOffset]::UtcNow.AddSeconds(15)
while ([DateTimeOffset]::UtcNow -lt $readyDeadline) {
    $lines = Read-LogLinesSafe $supLogPath
    $hasGuard = ($lines | Where-Object { $_ -match '\[launch\] guard pid=\d+' }).Count -gt 0
    $hasCore = ($lines | Where-Object { $_ -match '\[launch\] core pid=\d+' }).Count -gt 0
    $hasShell = ($lines | Where-Object { $_ -match '\[launch\] shell pid=\d+' }).Count -gt 0
    if ($hasGuard -and $hasCore -and $hasShell) {
        break
    }
    Start-Sleep -Milliseconds 300
}

$stopReason = 'completed'
try {
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $sampleIdx = 0

    while ($true) {
        $sampleIdx++
        $nowUtc = [DateTimeOffset]::UtcNow
        $lines = Read-LogLinesSafe $supLogPath

        $guardPids = @()
        $corePids = @()
        $shellPids = @()
        $yieldEvents = 0
        $safeModeCount = 0
        $activeGame = $null
        $coreState = 'unknown'

        foreach ($line in $lines) {
            if ($line -match '\[launch\] guard pid=(\d+)') { $guardPids += [int]$Matches[1] }
            elseif ($line -match '\[launch\] core pid=(\d+)') { $corePids += [int]$Matches[1] }
            elseif ($line -match '\[launch\] shell pid=(\d+)') { $shellPids += [int]$Matches[1] }

            if ($line -match 'safe_mode') { $safeModeCount++ }
            if ($line -match 'paused_game|yielding|game_yield|game_process') {
                if ($line -match '"state"\s*:\s*"([^"]+)"') { $coreState = $Matches[1] }
                if ($line -match '"game_process"\s*:\s*"([^"]+)"') {
                    $activeGame = $Matches[1]
                    $yieldEvents++
                } elseif ($line -match 'paused_game|game_yield') {
                    $yieldEvents++
                }
            }
        }

        $latestGuardPid = if ($guardPids.Count -gt 0) { [int]$guardPids[-1] } else { $null }
        $latestCorePid = if ($corePids.Count -gt 0) { [int]$corePids[-1] } else { $null }
        $latestShellPid = if ($shellPids.Count -gt 0) { [int]$shellPids[-1] } else { $null }

        $guardRestarts = [Math]::Max(0, $guardPids.Count - 1)
        $coreRestarts = [Math]::Max(0, $corePids.Count - 1)
        $shellRestarts = [Math]::Max(0, $shellPids.Count - 1)

        $sampleObj = [ordered]@{
            timestamp = $nowUtc.ToString('O')
            sample_index = $sampleIdx
            elapsed_seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)
            processes = [ordered]@{
                supervisor = Sample-ProcessMetrics $supProc.Id
                guard = Sample-ProcessMetrics $latestGuardPid
                core = Sample-ProcessMetrics $latestCorePid
                shell = Sample-ProcessMetrics $latestShellPid
            }
            storage = [ordered]@{
                guard_db_bytes = Get-FileSizeBytes $guardDbPath
                guard_wal_bytes = Get-FileSizeBytes ($guardDbPath + '-wal')
                core_db_bytes = Get-FileSizeBytes $coreDbPath
                core_wal_bytes = Get-FileSizeBytes ($coreDbPath + '-wal')
            }
            restarts = [ordered]@{
                guard = $guardRestarts
                core = $coreRestarts
                shell = $shellRestarts
                total = ($guardRestarts + $coreRestarts + $shellRestarts)
            }
            game_yield = [ordered]@{
                state = if ($null -ne $activeGame) { 'yielding' } else { 'idle' }
                core_state = $coreState
                active_game = $activeGame
                yield_events = $yieldEvents
            }
            safe_mode_events = $safeModeCount
        }

        $jsonLine = ($sampleObj | ConvertTo-Json -Depth 6 -Compress)
        [System.IO.File]::AppendAllText($metricsPath, $jsonLine + "`n", $utf8NoBom)
        $samples.Add($sampleObj) | Out-Null

        Write-Host ("[{0}] #{1} elapsed={2}s alive(S/G/C/Sh)={3}/{4}/{5}/{6} WS(MB)={7}/{8}/{9}/{10} restarts={11} game={12}" -f `
            $nowUtc.ToString('HH:mm:ss'), $sampleIdx, $sampleObj.elapsed_seconds,
            $(if ($sampleObj.processes.supervisor.alive) { '1' } else { '0' }),
            $(if ($sampleObj.processes.guard.alive) { '1' } else { '0' }),
            $(if ($sampleObj.processes.core.alive) { '1' } else { '0' }),
            $(if ($sampleObj.processes.shell.alive) { '1' } else { '0' }),
            $sampleObj.processes.supervisor.working_set_mb,
            $sampleObj.processes.guard.working_set_mb,
            $sampleObj.processes.core.working_set_mb,
            $sampleObj.processes.shell.working_set_mb,
            $sampleObj.restarts.total,
            $sampleObj.game_yield.state)

        if (Test-Path $stopFile) {
            $stopReason = 'stop_file'
            break
        }
        if ($sw.Elapsed.TotalSeconds -ge $totalSeconds) {
            break
        }

        $remaining = [Math]::Max(1, [int][Math]::Ceiling($totalSeconds - $sw.Elapsed.TotalSeconds))
        $sleepSec = [Math]::Min($IntervalSeconds, $remaining)
        for ($s = 0; $s -lt $sleepSec; $s++) {
            if (Test-Path $stopFile) {
                $stopReason = 'stop_file'
                break
            }
            Start-Sleep -Seconds 1
        }
        if ($stopReason -eq 'stop_file') {
            break
        }
    }
} finally {
    Write-Host "=== 停止隔离栈进程 ==="
    try {
        & $supExe stop --data-root $stackDir 2>$null | Out-Null
    } catch {}

    $waitDeadline = [DateTimeOffset]::UtcNow.AddSeconds(8)
    while ([DateTimeOffset]::UtcNow -lt $waitDeadline) {
        try {
            $p = Get-Process -Id $supProc.Id -ErrorAction Stop
            if ($p.HasExited) { break }
        } catch {
            break
        }
        Start-Sleep -Milliseconds 250
    }

    # 兜底清理本次隔离栈启动的残留进程（绝不触碰其他进程）
    $pidsToClean = New-Object System.Collections.Generic.HashSet[int]
    $pidsToClean.Add($supProc.Id) | Out-Null
    if ($samples.Count -gt 0) {
        $last = $samples[$samples.Count - 1]
        foreach ($role in @('guard', 'core', 'shell')) {
            $pidVal = $last.processes[$role].pid
            if ($null -ne $pidVal) { $pidsToClean.Add([int]$pidVal) | Out-Null }
        }
    }
    foreach ($pidItem in $pidsToClean) {
        try {
            $proc = Get-Process -Id $pidItem -ErrorAction Stop
            if (-not $proc.HasExited) {
                Stop-Process -Id $pidItem -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
}

$endedUtc = [DateTimeOffset]::UtcNow

function Summarize-Role([string]$roleName) {
    $roleSamples = @($samples | ForEach-Object { $_.processes[$roleName] })
    $total = $roleSamples.Count
    $aliveCount = ($roleSamples | Where-Object { $_.alive }).Count
    $wsList = @($roleSamples | Where-Object { $_.alive } | ForEach-Object { [double]$_.working_set_mb })
    $handleList = @($roleSamples | Where-Object { $_.alive } | ForEach-Object { [int]$_.handles })
    $wsStart = if ($wsList.Count -gt 0) { $wsList[0] } else { 0.0 }
    $wsEnd = if ($wsList.Count -gt 0) { $wsList[-1] } else { 0.0 }
    $wsPeak = if ($wsList.Count -gt 0) { ($wsList | Measure-Object -Maximum).Maximum } else { 0.0 }
    $wsDelta = [Math]::Round($wsEnd - $wsStart, 2)
    $hPeak = if ($handleList.Count -gt 0) { ($handleList | Measure-Object -Maximum).Maximum } else { 0 }
    $hEnd = if ($handleList.Count -gt 0) { $handleList[-1] } else { 0 }
    return [ordered]@{
        role = $roleName
        alive_ratio = "$aliveCount/$total"
        all_alive = ($total -gt 0 -and $aliveCount -eq $total)
        ws_start_mb = [Math]::Round($wsStart, 2)
        ws_peak_mb = [Math]::Round($wsPeak, 2)
        ws_end_mb = [Math]::Round($wsEnd, 2)
        ws_delta_mb = $wsDelta
        handles_peak = $hPeak
        handles_end = $hEnd
    }
}

$roleStats = @(
    (Summarize-Role 'supervisor'),
    (Summarize-Role 'guard'),
    (Summarize-Role 'core'),
    (Summarize-Role 'shell')
)

$lastSample = if ($samples.Count -gt 0) { $samples[$samples.Count - 1] } else { $null }
$totalRestarts = if ($null -ne $lastSample) { [int]$lastSample.restarts.total } else { 0 }
$safeModeEvents = if ($null -ne $lastSample) { [int]$lastSample.safe_mode_events } else { 0 }
$peakGuardDbKb = [Math]::Round((($samples | ForEach-Object { [double]$_.storage.guard_db_bytes } | Measure-Object -Maximum).Maximum) / 1KB, 2)
$peakGuardWalKb = [Math]::Round((($samples | ForEach-Object { [double]$_.storage.guard_wal_bytes } | Measure-Object -Maximum).Maximum) / 1KB, 2)
$peakCoreDbKb = [Math]::Round((($samples | ForEach-Object { [double]$_.storage.core_db_bytes } | Measure-Object -Maximum).Maximum) / 1KB, 2)
$peakCoreWalKb = [Math]::Round((($samples | ForEach-Object { [double]$_.storage.core_wal_bytes } | Measure-Object -Maximum).Maximum) / 1KB, 2)
$finalGuardDbKb = if ($null -ne $lastSample) { [Math]::Round($lastSample.storage.guard_db_bytes / 1KB, 2) } else { 0 }
$finalGuardWalKb = if ($null -ne $lastSample) { [Math]::Round($lastSample.storage.guard_wal_bytes / 1KB, 2) } else { 0 }
$finalCoreDbKb = if ($null -ne $lastSample) { [Math]::Round($lastSample.storage.core_db_bytes / 1KB, 2) } else { 0 }
$finalCoreWalKb = if ($null -ne $lastSample) { [Math]::Round($lastSample.storage.core_wal_bytes / 1KB, 2) } else { 0 }

$allAlive = ($roleStats | Where-Object { -not $_.all_alive }).Count -eq 0
$maxDeltaMb = ($roleStats | ForEach-Object { [double]$_.ws_delta_mb } | Measure-Object -Maximum).Maximum
$passed = ($samples.Count -ge 2) -and $allAlive -and ($totalRestarts -eq 0) -and ($safeModeEvents -eq 0) -and ($maxDeltaMb -lt 150.0)
$verdictText = if ($passed) { 'PASS' } else { 'FAIL' }
$bt = [string][char]96

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# 闲思 M8-2 长跑监控与稳定化报告")
[void]$md.AppendLine("")
[void]$md.AppendLine("- **判定结论**：**$verdictText**")
[void]$md.AppendLine("- **运行模式**：$(if ($isSmoke) { '短时冒烟验证' } else { '7 天无人值守长跑' })")
[void]$md.AppendLine("- **开始时间 (UTC)**：$($startedUtc.ToString('O'))")
[void]$md.AppendLine("- **结束时间 (UTC)**：$($endedUtc.ToString('O'))")
[void]$md.AppendLine("- **采样次数 / 间隔**：$($samples.Count) 次 / $IntervalSeconds 秒（结束原因：$stopReason）")
[void]$md.AppendLine("- **输出目录**：${bt}${resolvedOut}${bt}（零 UAC，严格隔离，未触碰真实桌面/下载/回收站）")
[void]$md.AppendLine("")
[void]$md.AppendLine("## 1. 进程存活、内存与句柄统计")
[void]$md.AppendLine("")
[void]$md.AppendLine("| 进程 | 存活采样比 | 初始工作集 (MB) | 峰值工作集 (MB) | 结束工作集 (MB) | 净增 (MB) | 峰值句柄数 | 结束句柄数 |")
[void]$md.AppendLine("| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |")
foreach ($r in $roleStats) {
    [void]$md.AppendLine("| $($r.role) | $($r.alive_ratio) | $($r.ws_start_mb) | $($r.ws_peak_mb) | $($r.ws_end_mb) | $($r.ws_delta_mb) | $($r.handles_peak) | $($r.handles_end) |")
}
[void]$md.AppendLine("")
[void]$md.AppendLine("## 2. 数据库与 WAL 体积统计")
[void]$md.AppendLine("")
[void]$md.AppendLine("| 文件 | 峰值体积 (KB) | 结束体积 (KB) |")
[void]$md.AppendLine("| --- | ---: | ---: |")
[void]$md.AppendLine("| ${bt}guard.db${bt} | $peakGuardDbKb | $finalGuardDbKb |")
[void]$md.AppendLine("| ${bt}guard.db-wal${bt} | $peakGuardWalKb | $finalGuardWalKb |")
[void]$md.AppendLine("| ${bt}core.db${bt} | $peakCoreDbKb | $finalCoreDbKb |")
[void]$md.AppendLine("| ${bt}core.db-wal${bt} | $peakCoreWalKb | $finalCoreWalKb |")
[void]$md.AppendLine("")
[void]$md.AppendLine("## 3. 崩溃重启与游戏让路状态")
[void]$md.AppendLine("")
[void]$md.AppendLine("- **非预期崩溃重启总次数**：$totalRestarts（Guard=$($lastSample.restarts.guard), Core=$($lastSample.restarts.core), Shell=$($lastSample.restarts.shell)）")
[void]$md.AppendLine("- **安全模式触发次数**：$safeModeEvents")
[void]$md.AppendLine("- **游戏让路状态**：$($lastSample.game_yield.state)（累计让路事件：$($lastSample.game_yield.yield_events)，当前活跃游戏：$(if ($null -ne $lastSample.game_yield.active_game) { $lastSample.game_yield.active_game } else { '无' })）")
[void]$md.AppendLine("- **原始指标流**：${bt}${metricsPath}${bt}")

[System.IO.File]::WriteAllText($reportPath, $md.ToString(), $utf8NoBom)
Write-Host "=== 报告已生成：$reportPath (结论: $verdictText) ==="

if (-not $passed) {
    exit 1
}
exit 0
