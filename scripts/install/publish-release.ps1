#Requires -Version 5.1
<#
.SYNOPSIS
    闲思 win-x64 自包含发布打包脚本（ADR-036 / ADR-039）。
.DESCRIPTION
    一键发布 win-x64 自包含产物到指定暂存目录（默认 D:\Xiansi\_spike\release-staging），
    目录布局与 C:\Program Files\Xiansi\ 一一对应，并生成带 SHA-256 校验和的 manifest.json。
    自动检测可选组件 Agent / Confirm：未合入前跳过并打印提示，合入后自动纳入。
#>
param(
    [string]$OutputDir = "D:\Xiansi\_spike\release-staging",
    [string]$Configuration = "Release",
    [string]$Runtime = "win-x64",
    [string]$Version = "0.7.4",
    [switch]$SkipMissing,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

function Write-Info {
    param([string]$Message)
    $ts = (Get-Date).ToUniversalTime().ToString("o")
    Write-Host "[$ts] $Message"
}

function Invoke-Native {
    param(
        [string]$FilePath,
        [string[]]$ArgumentList
    )
    $cmdText = "$FilePath " + ($ArgumentList -join " ")
    Write-Info ">>> $cmdText"
    if ($DryRun) {
        Write-Info "[DRY-RUN] 跳过实际执行：$cmdText"
        return
    }
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $FilePath @ArgumentList
        $code = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }
    if ($code -ne 0) {
        throw "命令失败 (exit=$code): $cmdText"
    }
}

$componentDefs = @(
    @{ Name = "Guard";      Project = "src\Xiansi.Guard\Xiansi.Guard.csproj";           Required = $true },
    @{ Name = "Supervisor"; Project = "src\Xiansi.Supervisor\Xiansi.Supervisor.csproj"; Required = $true },
    @{ Name = "Core";       Project = "src\Xiansi.Core\Xiansi.Core.csproj";             Required = $true },
    @{ Name = "Shell";      Project = "src\Xiansi.Shell\Xiansi.Shell.csproj";           Required = $true },
    @{ Name = "Agent";      Project = "src\Xiansi.Agent\Xiansi.Agent.csproj";           Required = $false },
    @{ Name = "Confirm";    Project = "src\Xiansi.Confirm\Xiansi.Confirm.csproj";       Required = $false }
)

Write-Info "========== 开始打包闲思 win-x64 自包含发布包 =========="
Write-Info "仓库根目录：$repoRoot"
Write-Info "输出目录：$OutputDir"
Write-Info "配置：$Configuration | 运行时：$Runtime | 版本：$Version | DryRun：$DryRun"

if (-not $DryRun) {
    $envScript = Join-Path (Join-Path $repoRoot "scripts") "env.ps1"
    if (Test-Path -LiteralPath $envScript) {
        . $envScript
    }
    if (-not (Test-Path -LiteralPath $OutputDir)) {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }
}

$manifestComponents = @()
$skippedOptional = @()

foreach ($comp in $componentDefs) {
    $name = $comp.Name
    $projRel = $comp.Project
    $projFull = Join-Path $repoRoot $projRel
    $destDir = Join-Path $OutputDir $name

    if (-not (Test-Path -LiteralPath $projFull)) {
        if (-not $comp.Required -or $SkipMissing) {
            Write-Info "[跳过] 未找到组件工程 $name ($projRel)（可选组件或已启用 -SkipMissing），自动跳过。"
            $skippedOptional += $name
            $manifestComponents += [ordered]@{
                name       = $name
                project    = $projRel
                required   = $comp.Required
                present    = $false
                status     = "skipped_missing"
                fileCount  = 0
                totalBytes = 0
                files      = @()
            }
            continue
        }
        throw "缺少必需组件工程：$name ($projFull)"
    }

    Write-Info "发布组件 $name -> $destDir"
    if (-not $DryRun) {
        if (Test-Path -LiteralPath $destDir) {
            Remove-Item -LiteralPath $destDir -Recurse -Force
        }
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }

    $pubArgs = @(
        "publish", $projFull,
        "-c", $Configuration,
        "-r", $Runtime,
        "--self-contained", "true",
        "-p:PublishSingleFile=false",
        "-p:IncludeNativeLibrariesForSelfExtract=false",
        "-o", $destDir
    )
    Invoke-Native -FilePath "dotnet" -ArgumentList $pubArgs

    if ($name -eq "Guard") {
        $workerSrc = Join-Path $repoRoot "src\Xiansi.Guard\Bilibili\Workers\bili-platform-worker.mjs"
        $workerDstDir = Join-Path (Join-Path $destDir "Bilibili") "Workers"
        $workerDst = Join-Path $workerDstDir "bili-platform-worker.mjs"
        if (Test-Path -LiteralPath $workerSrc) {
            if (-not $DryRun) {
                if (-not (Test-Path -LiteralPath $workerDst)) {
                    Write-Info "补齐 B 站平台浏览器执行脚本：$workerSrc -> $workerDst"
                    New-Item -ItemType Directory -Path $workerDstDir -Force | Out-Null
                    Copy-Item -LiteralPath $workerSrc -Destination $workerDst -Force
                }
            }
            else {
                Write-Info "[DRY-RUN] 将包含 B 站平台浏览器执行脚本：$workerDst"
            }
        }
        else {
            throw "缺少 B 站平台浏览器执行脚本：$workerSrc"
        }
    }

    if ($name -eq "Shell") {
        $uiDistSrc = Join-Path (Join-Path $repoRoot "ui") "dist"
        $uiIndex = Join-Path $uiDistSrc "index.html"
        if (Test-Path -LiteralPath $uiIndex) {
            $uiDistDst = Join-Path (Join-Path $destDir "ui") "dist"
            Write-Info "复制控制台前端构建产物：$uiDistSrc -> $uiDistDst"
            if (-not $DryRun) {
                New-Item -ItemType Directory -Path $uiDistDst -Force | Out-Null
                Copy-Item -Path (Join-Path $uiDistSrc "*") -Destination $uiDistDst -Recurse -Force
            }
        }
        else {
            Write-Info "提示：未检测到 ui\dist\index.html，Shell 发布目录暂不含前端构建产物。"
        }
    }

    $fileEntries = @()
    $totalBytes = [int64]0
    if (-not $DryRun -and (Test-Path -LiteralPath $destDir)) {
        $allFiles = Get-ChildItem -LiteralPath $destDir -Recurse -File | Sort-Object FullName
        foreach ($f in $allFiles) {
            $rel = $f.FullName.Substring($destDir.Length).TrimStart('\', '/').Replace('\', '/')
            $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
            $totalBytes += $f.Length
            $fileEntries += [ordered]@{
                relativePath = $rel
                sizeBytes    = $f.Length
                sha256       = $hash
            }
        }
    }

    $manifestComponents += [ordered]@{
        name       = $name
        project    = $projRel
        required   = $comp.Required
        present    = $true
        status     = if ($DryRun) { "dry_run" } else { "published" }
        fileCount  = $fileEntries.Count
        totalBytes = $totalBytes
        files      = $fileEntries
    }
}

$manifest = [ordered]@{
    schemaVersion   = 1
    version         = $Version
    runtime         = $Runtime
    configuration   = $Configuration
    builtAtUtc      = (Get-Date).ToUniversalTime().ToString("o")
    outputDir       = $OutputDir
    skippedOptional = $skippedOptional
    components      = $manifestComponents
}

$manifestPath = Join-Path $OutputDir "manifest.json"
if ($DryRun) {
    Write-Info "[DRY-RUN] 将生成清单文件：$manifestPath"
}
else {
    $json = $manifest | ConvertTo-Json -Depth 6
    [System.IO.File]::WriteAllText($manifestPath, $json, (New-Object System.Text.UTF8Encoding($false)))
    Write-Info "已生成发布清单：$manifestPath"
}

Write-Info "========== 打包完成 =========="
