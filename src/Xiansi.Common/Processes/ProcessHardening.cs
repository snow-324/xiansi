using System.Runtime.InteropServices;
using Windows.Win32;
using Windows.Win32.System.LibraryLoader;
using Windows.Win32.System.SystemServices;
using Windows.Win32.System.Threading;

#pragma warning disable CA1416 // 进程缓解与 DLL 目录 API 要求 Windows 8+；闲思只支持 Windows 11

namespace Xiansi.Common.Processes;

/// <summary>
/// 进程加固档位：按组件类型区分缓解项，避免破坏 .NET 10 JIT、WPF 或 WebView2。
/// </summary>
public enum ProcessHardeningProfile
{
    /// <summary>无界面后台进程（Supervisor / Core / Agent / Guard）：启用 DLL 搜索路径锁定 + 句柄检查 + 镜像加载限制 + 禁用扩展点与非系统字体。</summary>
    BackgroundService,

    /// <summary>桌面界面进程（Shell WPF+WebView2 / Confirm WPF）：启用 DLL 搜索路径锁定 + 句柄检查 + 镜像加载限制；不禁用扩展点与非系统字体以兼容 IME、WPF 与 WebView2。</summary>
    DesktopUi,
}

/// <summary>进程加固初始化开关。</summary>
public sealed record ProcessHardeningOptions
{
    /// <summary>控制开关环境变量名：设为 0 / false / off / disabled 时跳过进程加固（便于本地调试或覆盖率采集）。</summary>
    public const string DisableEnvVar = "XIANSI_PROCESS_HARDENING";

    /// <summary>显式关闭进程加固。</summary>
    public bool Disabled { get; init; }

    /// <summary>是否允许覆盖环境变量开关（测试用）。</summary>
    public bool IgnoreEnvironmentVariable { get; init; }
}

/// <summary>单次启动期加固结果报告。</summary>
public sealed record ProcessHardeningReport(
    ProcessHardeningProfile Profile,
    bool Disabled,
    bool AlreadyApplied,
    bool DefaultDllDirectoriesLocked,
    bool StrictHandleCheckApplied,
    bool ImageLoadPolicyApplied,
    bool ExtensionPointDisableApplied,
    bool FontDisableApplied,
    IReadOnlyList<string> Warnings)
{
    public bool Succeeded => Disabled || DefaultDllDirectoriesLocked;

    public string Summary => Disabled
        ? $"disabled(profile={Profile})"
        : $"profile={Profile} dll={DefaultDllDirectoriesLocked} handle={StrictHandleCheckApplied} img={ImageLoadPolicyApplied} ext={ExtensionPointDisableApplied} font={FontDisableApplied} warn={Warnings.Count}";
}

/// <summary>
/// 通用进程启动期安全加固基线（ADR-036 / ADR-039）：
/// <list type="bullet">
/// <item>第一时间调用 <c>SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)</c> 锁死 DLL 搜索路径，排除当前目录与不信任 PATH。</item>
/// <item>按 <see cref="ProcessHardeningProfile"/> 启用与 .NET 10 JIT、WPF、WebView2 兼容的 <c>SetProcessMitigationPolicy</c> 缓解项（绝不启用 DynamicCodePolicy 或强制签名策略）。</item>
/// <item>全过程幂等且可由 <see cref="ProcessHardeningOptions"/> 或环境变量 <c>XIANSI_PROCESS_HARDENING</c> 显式关闭，不影响自动化测试与覆盖率采集。</item>
/// </list>
/// </summary>
public static unsafe class ProcessHardening
{
    private static readonly object Gate = new();
    private static ProcessHardeningReport? _appliedReport;

    /// <summary>检查环境变量是否显式禁用了进程加固。</summary>
    public static bool IsDisabledByEnvironment(string? envValue = null)
    {
        var raw = envValue ?? Environment.GetEnvironmentVariable(ProcessHardeningOptions.DisableEnvVar);
        if (string.IsNullOrWhiteSpace(raw))
        {
            return false;
        }

        return raw.Trim().ToLowerInvariant() is "0" or "false" or "off" or "disabled" or "no";
    }

    /// <summary>在进程入口第一时间应用启动期安全加固基线（幂等）。</summary>
    public static ProcessHardeningReport ApplyStartupBaseline(
        ProcessHardeningProfile profile,
        ProcessHardeningOptions? options = null)
    {
        options ??= new ProcessHardeningOptions();
        if (options.Disabled || (!options.IgnoreEnvironmentVariable && IsDisabledByEnvironment()))
        {
            return new ProcessHardeningReport(
                Profile: profile,
                Disabled: true,
                AlreadyApplied: false,
                DefaultDllDirectoriesLocked: false,
                StrictHandleCheckApplied: false,
                ImageLoadPolicyApplied: false,
                ExtensionPointDisableApplied: false,
                FontDisableApplied: false,
                Warnings: []);
        }

        lock (Gate)
        {
            if (_appliedReport is { } existing)
            {
                return existing with { AlreadyApplied = true };
            }

            var warnings = new List<string>();
            if (!OperatingSystem.IsWindows())
            {
                warnings.Add("non_windows_platform");
                var nonWin = new ProcessHardeningReport(
                    Profile: profile,
                    Disabled: false,
                    AlreadyApplied: false,
                    DefaultDllDirectoriesLocked: false,
                    StrictHandleCheckApplied: false,
                    ImageLoadPolicyApplied: false,
                    ExtensionPointDisableApplied: false,
                    FontDisableApplied: false,
                    Warnings: warnings);
                _appliedReport = nonWin;
                return nonWin;
            }

            var dllLocked = ApplyDefaultDllDirectories(warnings);
            var strictHandle = ApplyStrictHandleCheck(warnings);
            var imageLoad = ApplyImageLoadPolicy(warnings);

            var extDisabled = false;
            var fontDisabled = false;
            if (profile == ProcessHardeningProfile.BackgroundService)
            {
                extDisabled = ApplyExtensionPointDisable(warnings);
                fontDisabled = ApplyFontDisable(warnings);
            }

            var report = new ProcessHardeningReport(
                Profile: profile,
                Disabled: false,
                AlreadyApplied: false,
                DefaultDllDirectoriesLocked: dllLocked,
                StrictHandleCheckApplied: strictHandle,
                ImageLoadPolicyApplied: imageLoad,
                ExtensionPointDisableApplied: extDisabled,
                FontDisableApplied: fontDisabled,
                Warnings: warnings);

            _appliedReport = report;
            return report;
        }
    }

    private static bool ApplyDefaultDllDirectories(List<string> warnings)
    {
        var flags = LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_SYSTEM32
            | LOAD_LIBRARY_FLAGS.LOAD_LIBRARY_SEARCH_APPLICATION_DIR;
        if (PInvoke.SetDefaultDllDirectories(flags))
        {
            return true;
        }

        warnings.Add($"SetDefaultDllDirectories failed (win32={Marshal.GetLastPInvokeError()})");
        return false;
    }

    private static bool ApplyStrictHandleCheck(List<string> warnings)
    {
        // 位 0 = RaiseExceptionOnInvalidHandleReference，位 1 = HandleExceptionsPermanentlyEnabled
        var policy = new PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY();
        policy.Anonymous.Flags = 0x3u;
        if (PInvoke.SetProcessMitigationPolicy(
            PROCESS_MITIGATION_POLICY.ProcessStrictHandleCheckPolicy,
            &policy,
            (nuint)sizeof(PROCESS_MITIGATION_STRICT_HANDLE_CHECK_POLICY)))
        {
            return true;
        }

        warnings.Add($"ProcessStrictHandleCheckPolicy failed (win32={Marshal.GetLastPInvokeError()})");
        return false;
    }

    private static bool ApplyImageLoadPolicy(List<string> warnings)
    {
        // 位 0 = NoRemoteImages，位 1 = NoLowMandatoryLabelImages，位 2 = PreferSystem32Images
        var policy = new PROCESS_MITIGATION_IMAGE_LOAD_POLICY();
        policy.Anonymous.Flags = 0x7u;
        if (PInvoke.SetProcessMitigationPolicy(
            PROCESS_MITIGATION_POLICY.ProcessImageLoadPolicy,
            &policy,
            (nuint)sizeof(PROCESS_MITIGATION_IMAGE_LOAD_POLICY)))
        {
            return true;
        }

        warnings.Add($"ProcessImageLoadPolicy failed (win32={Marshal.GetLastPInvokeError()})");
        return false;
    }

    private static bool ApplyExtensionPointDisable(List<string> warnings)
    {
        // 位 0 = DisableExtensionPoints
        var policy = new PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY();
        policy.Anonymous.Flags = 0x1u;
        if (PInvoke.SetProcessMitigationPolicy(
            PROCESS_MITIGATION_POLICY.ProcessExtensionPointDisablePolicy,
            &policy,
            (nuint)sizeof(PROCESS_MITIGATION_EXTENSION_POINT_DISABLE_POLICY)))
        {
            return true;
        }

        warnings.Add($"ProcessExtensionPointDisablePolicy failed (win32={Marshal.GetLastPInvokeError()})");
        return false;
    }

    private static bool ApplyFontDisable(List<string> warnings)
    {
        // 位 0 = DisableNonSystemFonts
        var policy = new PROCESS_MITIGATION_FONT_DISABLE_POLICY();
        policy.Anonymous.Flags = 0x1u;
        if (PInvoke.SetProcessMitigationPolicy(
            PROCESS_MITIGATION_POLICY.ProcessFontDisablePolicy,
            &policy,
            (nuint)sizeof(PROCESS_MITIGATION_FONT_DISABLE_POLICY)))
        {
            return true;
        }

        warnings.Add($"ProcessFontDisablePolicy failed (win32={Marshal.GetLastPInvokeError()})");
        return false;
    }
}
