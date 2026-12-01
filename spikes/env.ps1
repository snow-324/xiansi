# . .\env.ps1 后使用用户级 .NET 10 SDK（M0 spike 专用）
$env:DOTNET_ROOT='D:\Xiansi\_toolchain\dotnet'
$env:PATH="D:\Xiansi\_toolchain\dotnet;$env:PATH"
$env:DOTNET_CLI_TELEMETRY_OPTOUT='1'; $env:DOTNET_NOLOGO='1'
$env:DOTNET_CLI_HOME='D:\Xiansi\_toolchain\clihome'
$env:NUGET_PACKAGES='D:\Xiansi\_toolchain\nuget'
$env:PLAYWRIGHT_BROWSERS_PATH='D:\Xiansi\_toolchain\ms-playwright'
