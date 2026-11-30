# 闲思开发环境（Git Bash）：source scripts/env.sh
# 使用 D 盘用户级 .NET 10 SDK 与 NuGet 缓存（由 M0 安装，免管理员）。不设置、不读取任何 API Key。
export DOTNET_ROOT='D:\Xiansi\_toolchain\dotnet'
export PATH="/d/Xiansi/_toolchain/dotnet:$PATH"
export DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export DOTNET_CLI_HOME='D:\Xiansi\_toolchain\clihome'
export NUGET_PACKAGES='D:\Xiansi\_toolchain\nuget'
export PLAYWRIGHT_BROWSERS_PATH='D:\Xiansi\_toolchain\ms-playwright'
