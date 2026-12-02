# 闲思 M1 测试脚本：构建（含构建期二进制扫描）→ 跑全部测试并收集覆盖率 → 生成 HTML 报告与文本汇总 → 校验策略核心 100% 分支覆盖。
#   .\scripts\test.ps1
# 输出：artifacts\coverage\coverage.cobertura.*.xml、artifacts\coverage\report\index.html、artifacts\coverage\summary.md
# 测试只使用 D:\Xiansi\_spike\m1-tests\ 与 D:\Xiansi\_spike\rt16-tests\ 下的临时目录，回收站用替身；不读取任何真实 Key。
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot\env.ps1"
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'artifacts\coverage'
if (Test-Path $out) { Remove-Item -Recurse -Force $out }

& "$PSScriptRoot\build.ps1"

dotnet build "$root\tests\Xiansi.Guard.RedTeam.Tests" -c Debug -p:RestoreSources=D:\Xiansi\_toolchain\nuget
if ($LASTEXITCODE -ne 0) { throw "redteam build failed ($LASTEXITCODE)" }

dotnet test --project "$root\tests\Xiansi.Guard.Tests" -c Debug --no-build `
    --coverlet --coverlet-output-format cobertura --coverlet-include '[Xiansi.Guard]*' --coverlet-skip-auto-props `
    --results-directory $out
$testExit = $LASTEXITCODE

dotnet test --project "$root\tests\Xiansi.Guard.RedTeam.Tests" -c Debug --no-build
$redTeamExit = $LASTEXITCODE

dotnet test --project "$root\tests\Xiansi.BinScan.Tests" -c Debug --no-build
$binScanTestExit = $LASTEXITCODE

$xml = Get-ChildItem $out -Filter 'coverage.cobertura.*.xml' | Select-Object -First 1
if ($null -eq $xml) { throw 'no coverage file produced' }

Push-Location $root
try {
    dotnet tool restore | Out-Null
    dotnet tool run reportgenerator "-reports:$($xml.FullName)" "-targetdir:$out\report" '-reporttypes:Html;TextSummary' '-classfilters:-Windows.Win32.*' | Out-Null
} finally { Pop-Location }

$env:PYTHONIOENCODING = 'utf-8'
python -I "$PSScriptRoot\coverage_summary.py" $xml.FullName --out "$out\summary.md"
$covExit = $LASTEXITCODE

if ($testExit -ne 0) { throw "tests failed ($testExit)" }
if ($redTeamExit -ne 0) { throw "redteam tests failed ($redTeamExit)" }
if ($binScanTestExit -ne 0) { throw "binscan tests failed ($binScanTestExit)" }
if ($covExit -ne 0) { throw 'policy core is below 100% branch coverage' }
Write-Host "OK: all tests (including RedTeam and BinScan) passed; policy core at 100% branch coverage. Report: $out\report\index.html"
