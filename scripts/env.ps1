# 闲思开发环境（PowerShell）：. .\scripts\env.ps1
# 使用 D 盘用户级 .NET 10 SDK 与 NuGet 缓存（由 M0 安装，免管理员）。不设置、不读取任何 API Key。
$env:DOTNET_ROOT = 'D:\Xiansi\_toolchain\dotnet'
$env:PATH = "D:\Xiansi\_toolchain\dotnet;$env:PATH"
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_SKIP_FIRST_TIME_EXPERIENCE = '1'
$env:DOTNET_CLI_HOME = 'D:\Xiansi\_toolchain\clihome'
$env:NUGET_PACKAGES = 'D:\Xiansi\_toolchain\nuget'
$env:PLAYWRIGHT_BROWSERS_PATH = 'D:\Xiansi\_toolchain\ms-playwright'
