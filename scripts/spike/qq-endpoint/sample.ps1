# 闲思 M9-QQ-0 协议端资源采样脚本（只读）
# 用途：每 5 秒只读采集 WSL2 (vmmem/VmmemWSL)、Docker 容器、GPU 显存与当前前台进程名，
#       持续输出 UTF-8 CSV 到 D:\Xiansi\_spike\qq-endpoint\samples\。
# 安全承诺：本脚本仅读取系统状态，不修改任何系统设置，不调用任何窗口激活或键鼠模拟 API。
#
# 用法示例：
#   .\scripts\spike\qq-endpoint\sample.ps1
#   .\scripts\spike\qq-endpoint\sample.ps1 -Label c3-game -DurationMinutes 30
#   .\scripts\spike\qq-endpoint\sample.ps1 -Once

[CmdletBinding()]
param(
    [ValidateRange(1, 3600)]
    [int]$IntervalSeconds = 5,

    [ValidateRange(0, 1440)]
    [int]$DurationMinutes = 0,

    [string]$ContainerName = 'xiansi-qq-endpoint',

    [string]$OutputDir = 'D:\Xiansi\_spike\qq-endpoint\samples',

    [string]$Label = 'sample',

    [switch]$Once
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# 只读前台窗口进程查询（仅使用只读查询接口 GetForegroundWindow 与 GetWindowThreadProcessId）
if (-not ('Xiansi.Spike.ReadOnlyForegroundQuery' -as [type])) {
    Add-Type -Namespace 'Xiansi.Spike' -Name 'ReadOnlyForegroundQuery' -MemberDefinition @'
        [System.Runtime.InteropServices.DllImport("user32.dll")]
        public static extern System.IntPtr GetForegroundWindow();

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        public static extern uint GetWindowThreadProcessId(System.IntPtr hWnd, out uint lpdwProcessId);
'@
}

function Get-ForegroundProcessName {
    try {
        $hwnd = [Xiansi.Spike.ReadOnlyForegroundQuery]::GetForegroundWindow()
        if ($hwnd -eq [System.IntPtr]::Zero) {
            return ''
        }
        [uint32]$procId = 0
        [void][Xiansi.Spike.ReadOnlyForegroundQuery]::GetWindowThreadProcessId($hwnd, [ref]$procId)
        if ($procId -eq 0) {
            return ''
        }
        $proc = Get-Process -Id ([int]$procId) -ErrorAction SilentlyContinue
        if ($null -ne $proc) {
            return [string]$proc.ProcessName
        }
        return "pid:$procId"
    } catch {
        return ''
    }
}

function Get-VmmemMetrics {
    param(
        [hashtable]$PreviousState
    )

    $nowUtc = [DateTime]::UtcNow
    $procs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '^vmmem' })

    if ($procs.Count -eq 0) {
        $PreviousState['TimestampUtc'] = $nowUtc
        $PreviousState['CpuSeconds'] = $null
        return [ordered]@{
            ProcessName = 'N/A'
            WorkingSetMB = ''
            CpuPercent = ''
            CpuTotalSeconds = ''
        }
    }

    $names = ($procs | ForEach-Object { $_.ProcessName } | Select-Object -Unique) -join '+'
    $totalWsBytes = [double]0
    $totalCpuSec = [double]0
    $cpuReadable = $true

    foreach ($p in $procs) {
        $totalWsBytes += [double]$p.WorkingSet64
        try {
            $totalCpuSec += [double]$p.TotalProcessorTime.TotalSeconds
        } catch {
            $cpuReadable = $false
        }
    }

    $wsMb = [Math]::Round($totalWsBytes / 1MB, 2)
    $cpuPct = ''

    if ($cpuReadable -and $null -ne $PreviousState['CpuSeconds'] -and $null -ne $PreviousState['TimestampUtc']) {
        $elapsedSec = ($nowUtc - [DateTime]$PreviousState['TimestampUtc']).TotalSeconds
        $deltaCpu = $totalCpuSec - [double]$PreviousState['CpuSeconds']
        $logicalCores = [Math]::Max(1, [Environment]::ProcessorCount)
        if ($elapsedSec -gt 0 -and $deltaCpu -ge 0) {
            $cpuPct = [Math]::Round(($deltaCpu / ($elapsedSec * $logicalCores)) * 100.0, 2)
        }
    }

    $PreviousState['TimestampUtc'] = $nowUtc
    $PreviousState['CpuSeconds'] = if ($cpuReadable) { $totalCpuSec } else { $null }

    return [ordered]@{
        ProcessName = $names
        WorkingSetMB = $wsMb
        CpuPercent = $cpuPct
        CpuTotalSeconds = if ($cpuReadable) { [Math]::Round($totalCpuSec, 2) } else { '' }
    }
}

function Get-DockerStatsMetrics {
    param(
        [string]$TargetContainer
    )

    $dockerCmd = Get-Command docker -ErrorAction SilentlyContinue
    if ($null -eq $dockerCmd) {
        return [ordered]@{
            Status = 'docker_not_found'
            CpuPercent = ''
            MemUsage = ''
            MemPercent = ''
        }
    }

    try {
        $raw = & docker stats --no-stream --format '{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}' $TargetContainer 2>$null
        if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace(($raw -join ''))) {
            return [ordered]@{
                Status = 'container_stopped'
                CpuPercent = ''
                MemUsage = ''
                MemPercent = ''
            }
        }
        $line = ($raw | Select-Object -First 1).Trim()
        $parts = $line -split '\|'
        if ($parts.Count -ge 3) {
            return [ordered]@{
                Status = 'running'
                CpuPercent = $parts[0].Trim()
                MemUsage = $parts[1].Trim()
                MemPercent = $parts[2].Trim()
            }
        }
        return [ordered]@{
            Status = 'parse_error'
            CpuPercent = ''
            MemUsage = $line
            MemPercent = ''
        }
    } catch {
        return [ordered]@{
            Status = 'error'
            CpuPercent = ''
            MemUsage = ''
            MemPercent = ''
        }
    }
}

function Get-GpuMemoryUsedMiB {
    $nvidiaCmd = Get-Command nvidia-smi -ErrorAction SilentlyContinue
    if ($null -eq $nvidiaCmd) {
        return 'N/A'
    }

    try {
        $raw = & nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits 2>$null
        if ($LASTEXITCODE -ne 0 -or $null -eq $raw) {
            return 'N/A'
        }
        $vals = @($raw | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne '' })
        if ($vals.Count -eq 0) {
            return 'N/A'
        }
        return ($vals -join ';')
    } catch {
        return 'N/A'
    }
}

# 准备输出目录与 CSV 文件名
$safeLabel = ($Label -replace '[^a-zA-Z0-9_\-]', '_')
if ([string]::IsNullOrWhiteSpace($safeLabel)) {
    $safeLabel = 'sample'
}

if (-not (Test-Path -LiteralPath $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

$timestampTag = Get-Date -Format 'yyyyMMdd-HHmmss'
$csvPath = Join-Path -Path $OutputDir -ChildPath ("qq-endpoint-{0}-{1}.csv" -f $safeLabel, $timestampTag)
$stopFilePath = Join-Path -Path $OutputDir -ChildPath 'STOP'

$prevVmmem = @{
    TimestampUtc = $null
    CpuSeconds = $null
}

$startTime = Get-Date
$deadline = if ($DurationMinutes -gt 0) { $startTime.AddMinutes($DurationMinutes) } else { $null }
$sampleCount = 0
$peakVmmemMb = [double]0
$peakGpuMiB = [double]0

Write-Host "[sample] 开始只读采样：间隔 ${IntervalSeconds}s，容器 '$ContainerName'"
Write-Host "[sample] 输出文件：$csvPath"
if ($DurationMinutes -gt 0) {
    Write-Host "[sample] 计划时长：${DurationMinutes} 分钟（可随时按 Ctrl+C 或在输出目录新建 STOP 文件提前结束）"
} elseif (-not $Once) {
    Write-Host "[sample] 持续采样中：按 Ctrl+C 或在输出目录新建 STOP 文件结束"
}

try {
    while ($true) {
        if (Test-Path -LiteralPath $stopFilePath) {
            Write-Host "[sample] 检测到 STOP 文件，结束采样。"
            break
        }

        $nowLocal = Get-Date
        $vmmem = Get-VmmemMetrics -PreviousState $prevVmmem
        $docker = Get-DockerStatsMetrics -TargetContainer $ContainerName
        $gpuMem = Get-GpuMemoryUsedMiB
        $fgProc = Get-ForegroundProcessName

        $row = [PSCustomObject]@{
            timestamp          = $nowLocal.ToString('yyyy-MM-ddTHH:mm:ssK')
            vmmem_process      = $vmmem.ProcessName
            vmmem_ws_mb        = $vmmem.WorkingSetMB
            vmmem_cpu_pct      = $vmmem.CpuPercent
            vmmem_cpu_sec      = $vmmem.CpuTotalSeconds
            container_status   = $docker.Status
            container_cpu_pct  = $docker.CpuPercent
            container_mem      = $docker.MemUsage
            container_mem_pct  = $docker.MemPercent
            gpu_mem_used_mib   = $gpuMem
            foreground_process = $fgProc
        }

        $row | Export-Csv -LiteralPath $csvPath -Append -NoTypeInformation -Encoding UTF8
        $sampleCount++

        if ($vmmem.WorkingSetMB -is [double] -and $vmmem.WorkingSetMB -gt $peakVmmemMb) {
            $peakVmmemMb = $vmmem.WorkingSetMB
        }
        $firstGpuVal = 0.0
        if ($gpuMem -ne 'N/A' -and [double]::TryParse(($gpuMem -split ';')[0], [ref]$firstGpuVal)) {
            if ($firstGpuVal -gt $peakGpuMiB) {
                $peakGpuMiB = $firstGpuVal
            }
        }

        Write-Host ("[{0}] #{1} vmmem={2}MB ({3}%) | container={4} ({5}, {6}) | gpu={7}MiB | fg={8}" -f `
            $nowLocal.ToString('HH:mm:ss'),
            $sampleCount,
            $(if ($vmmem.WorkingSetMB -ne '') { $vmmem.WorkingSetMB } else { 'N/A' }),
            $(if ($vmmem.CpuPercent -ne '') { $vmmem.CpuPercent } else { '-' }),
            $docker.Status,
            $(if ($docker.MemUsage -ne '') { $docker.MemUsage } else { '-' }),
            $(if ($docker.CpuPercent -ne '') { $docker.CpuPercent } else { '-' }),
            $gpuMem,
            $(if ($fgProc -ne '') { $fgProc } else { '-' }))

        if ($Once) {
            break
        }

        if ($null -ne $deadline -and (Get-Date) -ge $deadline) {
            Write-Host "[sample] 已到达计划时长（${DurationMinutes} 分钟），结束采样。"
            break
        }

        Start-Sleep -Seconds $IntervalSeconds
    }
} finally {
    Write-Host ""
    Write-Host "[sample] 采样结束：共采集 $sampleCount 条样本"
    Write-Host "[sample] 峰值 vmmem 工作集：${peakVmmemMb} MB | 峰值 GPU 显存：${peakGpuMiB} MiB"
    Write-Host "[sample] CSV 已保存至：$csvPath"
}
